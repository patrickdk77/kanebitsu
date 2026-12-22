package tpm

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/google/go-tpm/tpm2"

	"github.com/patrickdk77/kanebitsu/api"
)

type nvStore struct {
	t     *TPM
	index tpm2.TPMHandle
}

type nvState struct {
	defined bool
	written bool
	value   uint64
	name    tpm2.TPM2BName
}

type genFile struct {
	Generation uint64 `json:"generation"`
	Counter    uint64 `json:"counter"`
}

func (s *nvStore) path() string {
	return filepath.Join(s.t.dir, fmt.Sprintf("tpm-nv-%08x.json", uint32(s.index)))
}

func (s *nvStore) Load() (uint64, error) {
	s.t.mu.Lock()
	defer s.t.mu.Unlock()
	if s.t.closed {
		return 0, errClosed
	}
	_, f, err := s.current()
	if err != nil {
		return 0, err
	}
	return f.Generation, nil
}

func (s *nvStore) Store(gen uint64) error {
	s.t.mu.Lock()
	defer s.t.mu.Unlock()
	if s.t.closed {
		return errClosed
	}
	st, f, err := s.current()
	if err != nil {
		return err
	}
	if gen < f.Generation {
		return fmt.Errorf("%w: %s holds generation %d, record generation is %d", api.ErrRollback, s.path(), f.Generation, gen)
	}
	if gen == f.Generation {
		return nil
	}
	if !st.defined {
		if err := s.define(); err != nil {
			return err
		}
		if st, err = s.read(); err != nil {
			return err
		}
	}
	if st.written {
		if err := s.writeFile(genFile{Generation: gen, Counter: st.value + 1}); err != nil {
			return err
		}
		return s.increment(st.name)
	}
	if err := s.increment(st.name); err != nil {
		return err
	}
	if st, err = s.read(); err != nil {
		return err
	}
	return s.writeFile(genFile{Generation: gen, Counter: st.value})
}

func (s *nvStore) writeFile(f genFile) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return writeFileAtomic(s.t.dir, s.path(), append(b, '\n'), "generation file")
}

func (s *nvStore) current() (nvState, genFile, error) {
	st, err := s.read()
	if err != nil {
		return nvState{}, genFile{}, err
	}
	var f genFile
	b, err := os.ReadFile(s.path())
	exists := err == nil
	switch {
	case exists:
		if err := json.Unmarshal(b, &f); err != nil {
			return nvState{}, genFile{}, fmt.Errorf("tpm: parse %s: %w", s.path(), err)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return nvState{}, genFile{}, fmt.Errorf("tpm: read generation file: %w", err)
	}
	if exists && st.written && f.Counter == st.value+1 {
		if err := s.increment(st.name); err != nil {
			return nvState{}, genFile{}, err
		}
		if st, err = s.read(); err != nil {
			return nvState{}, genFile{}, err
		}
	}
	switch {
	case !exists && st.written:
		return nvState{}, genFile{}, fmt.Errorf("%w: TPM NV counter 0x%08x is at %d but %s does not exist", api.ErrRollback, uint32(s.index), st.value, s.path())
	case exists && !st.written:
		return nvState{}, genFile{}, fmt.Errorf("%w: %s records counter %d but TPM NV counter 0x%08x has never been incremented", api.ErrRollback, s.path(), f.Counter, uint32(s.index))
	case exists && f.Counter != st.value:
		return nvState{}, genFile{}, fmt.Errorf("%w: %s records TPM NV counter 0x%08x at %d, but the counter is at %d", api.ErrRollback, s.path(), uint32(s.index), f.Counter, st.value)
	}
	return st, f, nil
}

func (s *nvStore) read() (nvState, error) {
	if uint32(s.index)>>24 != uint32(tpm2.TPMHTNVIndex) {
		return nvState{}, fmt.Errorf("tpm: 0x%08x is not an NV index handle", uint32(s.index))
	}
	rsp, err := tpm2.NVReadPublic{NVIndex: s.index}.Execute(s.t.tpm)
	if errors.Is(err, tpm2.TPMRCHandle) {
		return nvState{}, nil
	}
	if err != nil {
		return nvState{}, fmt.Errorf("tpm: read NV index 0x%08x public area: %w", uint32(s.index), err)
	}
	pub, err := rsp.NVPublic.Contents()
	if err != nil {
		return nvState{}, fmt.Errorf("tpm: parse NV index 0x%08x public area: %w", uint32(s.index), err)
	}
	a := pub.Attributes
	if a.NT != tpm2.TPMNTCounter || pub.DataSize != 8 || !a.AuthRead || !a.AuthWrite {
		return nvState{}, fmt.Errorf("tpm: NV index 0x%08x exists but is not an 8-byte counter with authread and authwrite", uint32(s.index))
	}
	st := nvState{defined: true, name: rsp.NVName}
	if !a.Written {
		return st, nil
	}
	st.written = true
	data, err := tpm2.NVRead{
		AuthHandle: tpm2.AuthHandle{Handle: s.index, Name: rsp.NVName, Auth: tpm2.PasswordAuth(nil)},
		NVIndex:    tpm2.NamedHandle{Handle: s.index, Name: rsp.NVName},
		Size:       8,
	}.Execute(s.t.tpm)
	if err != nil {
		return nvState{}, fmt.Errorf("tpm: read NV counter 0x%08x: %w", uint32(s.index), err)
	}
	if len(data.Data.Buffer) != 8 {
		return nvState{}, fmt.Errorf("tpm: NV counter 0x%08x returned %d bytes", uint32(s.index), len(data.Data.Buffer))
	}
	st.value = binary.BigEndian.Uint64(data.Data.Buffer)
	return st, nil
}

func (s *nvStore) define() error {
	_, err := tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		PublicInfo: tpm2.New2B(tpm2.TPMSNVPublic{
			NVIndex: s.index,
			NameAlg: tpm2.TPMAlgSHA256,
			Attributes: tpm2.TPMANV{
				AuthWrite: true,
				AuthRead:  true,
				NT:        tpm2.TPMNTCounter,
				NoDA:      true,
			},
			DataSize: 8,
		}),
	}.Execute(s.t.tpm)
	if err != nil {
		return fmt.Errorf("tpm: define NV counter 0x%08x: %w", uint32(s.index), err)
	}
	return nil
}

func (s *nvStore) increment(name tpm2.TPM2BName) error {
	_, err := tpm2.NVIncrement{
		AuthHandle: tpm2.AuthHandle{Handle: s.index, Name: name, Auth: tpm2.PasswordAuth(nil)},
		NVIndex:    tpm2.NamedHandle{Handle: s.index, Name: name},
	}.Execute(s.t.tpm)
	if err != nil {
		return fmt.Errorf("tpm: increment NV counter 0x%08x: %w", uint32(s.index), err)
	}
	return nil
}
