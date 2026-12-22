package tang

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"

	"github.com/patrickdk77/kanebitsu/api"
)

func RequestHash(unlock string, body []byte) string {
	h := sha256.New()
	h.Write([]byte(unlock))
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

func FormatInputsHeader(in []api.SealedInput) (string, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func ParseInputsHeader(h string) ([]api.SealedInput, error) {
	b, err := base64.StdEncoding.DecodeString(h)
	if err != nil {
		return nil, err
	}
	var in []api.SealedInput
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, err
	}
	return in, nil
}
