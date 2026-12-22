package server

import (
	"crypto/tls"
	"net/http"
	"time"
)

var readTimeout = 30 * time.Second

// WriteTimeout stays unset because a recovery request is held open for up to
// the hold time before the server writes its answer.
func NewHTTPServer(addr string, h http.Handler, tc *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		TLSConfig:         tc,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       readTimeout,
		IdleTimeout:       2 * time.Minute,
	}
}
