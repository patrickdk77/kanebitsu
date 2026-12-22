package driver

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

type panicAccounts struct{}

func (panicAccounts) Annotations(context.Context, string, string) (map[string]string, error) {
	panic("lookup exploded")
}

func TestServerOverUnixSocket(t *testing.T) {
	h := newHarness(t)
	h.d.accounts = panicAccounts{}
	endpoint := "unix://" + filepath.Join(t.TempDir(), "plugin", "csi.sock")
	lis, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(h.d, slog.New(slog.NewTextHandler(io.Discard, nil)))
	go srv.Serve(lis)
	defer srv.Stop()

	conn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	info, err := csi.NewIdentityClient(conn).GetPluginInfo(ctx, &csi.GetPluginInfoRequest{})
	if err != nil || info.Name != DriverName {
		t.Fatalf("GetPluginInfo = %v, %v", info, err)
	}
	node := csi.NewNodeClient(conn)
	_, err = node.NodePublishVolume(ctx, publishReq("csi-v1", h.target("v1"), podAttrs(), ""))
	if status.Code(err) != codes.Internal {
		t.Fatalf("publish with a panicking lookup: err = %v, want Internal", err)
	}
	if _, err := node.NodeGetCapabilities(ctx, &csi.NodeGetCapabilitiesRequest{}); err != nil {
		t.Fatalf("server unusable after a panic: %v", err)
	}
	_, err = node.NodeStageVolume(ctx, &csi.NodeStageVolumeRequest{})
	if status.Code(err) != codes.Unimplemented {
		t.Errorf("NodeStageVolume: err = %v, want Unimplemented", err)
	}

	l2, err := Listen(endpoint)
	if err != nil {
		t.Errorf("second Listen on a stale socket: %v", err)
	} else {
		l2.Close()
	}
	if _, err := Listen("tcp://192.0.2.1:1"); err == nil {
		t.Errorf("tcp endpoint accepted")
	}
}
