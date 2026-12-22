package kmsplugin

import (
	"context"
	"errors"
	"net"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	kmsapi "k8s.io/kms/apis/v2"
)

const kmsVersion = "v2"

func kmsAAD(cluster, keyID string) []byte {
	b := []byte("kanebitsu-kms-v2")
	for _, s := range []string{cluster, keyID} {
		b = append(b, 0)
		b = append(b, s...)
	}
	return b
}

type kmsServer struct {
	kmsapi.UnimplementedKeyManagementServiceServer
	p *Plugin
}

// ServeKMS does not check peer credentials itself; wrap ln with
// peercred.Wrap.
func (p *Plugin) ServeKMS(ln net.Listener) error {
	s := grpc.NewServer()
	kmsapi.RegisterKeyManagementServiceServer(s, &kmsServer{p: p})
	if !p.trackGRPC(s) {
		ln.Close()
		return nil
	}
	if err := s.Serve(ln); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
		return err
	}
	return nil
}

func (p *Plugin) activeKey() (string, *loadedKey) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.active == "" {
		return "", nil
	}
	ks := p.keys[p.active]
	if ks == nil {
		return p.active, nil
	}
	return p.active, ks.loaded
}

func (s *kmsServer) Status(ctx context.Context, _ *kmsapi.StatusRequest) (*kmsapi.StatusResponse, error) {
	id, lk := s.p.activeKey()
	switch {
	case id == "":
		return &kmsapi.StatusResponse{Version: kmsVersion, Healthz: "no active key"}, nil
	case lk == nil:
		return &kmsapi.StatusResponse{Version: kmsVersion, Healthz: "active key " + id + " is not loaded"}, nil
	}
	return &kmsapi.StatusResponse{Version: kmsVersion, Healthz: "ok", KeyId: id}, nil
}

func (s *kmsServer) Encrypt(ctx context.Context, req *kmsapi.EncryptRequest) (*kmsapi.EncryptResponse, error) {
	id, lk := s.p.activeKey()
	if lk == nil {
		return nil, status.Error(codes.Unavailable, "active key is not loaded")
	}
	var ct []byte
	err := lk.use(func(k Key) error {
		var err error
		ct, err = k.Seal(req.Plaintext, kmsAAD(s.p.cfg.Cluster, id))
		return err
	})
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "encrypt with key %s: %v", id, err)
	}
	return &kmsapi.EncryptResponse{Ciphertext: ct, KeyId: id}, nil
}

func (s *kmsServer) Decrypt(ctx context.Context, req *kmsapi.DecryptRequest) (*kmsapi.DecryptResponse, error) {
	if req.KeyId == "" {
		return nil, status.Error(codes.InvalidArgument, "key_id is empty")
	}
	s.p.mu.RLock()
	ks := s.p.keys[req.KeyId]
	var lk *loadedKey
	if ks != nil {
		lk = ks.loaded
	}
	s.p.mu.RUnlock()
	if ks == nil {
		return nil, status.Errorf(codes.NotFound, "unknown key %q", req.KeyId)
	}
	if lk == nil {
		return nil, status.Errorf(codes.Unavailable, "key %s is not loaded", req.KeyId)
	}
	var pt []byte
	err := lk.use(func(k Key) error {
		var err error
		pt, err = k.Open(req.Ciphertext, kmsAAD(s.p.cfg.Cluster, req.KeyId))
		return err
	})
	if errors.Is(err, errKeyGone) {
		return nil, status.Errorf(codes.NotFound, "key %s was dropped", req.KeyId)
	}
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "decrypt with key %s failed", req.KeyId)
	}
	return &kmsapi.DecryptResponse{Plaintext: pt}, nil
}
