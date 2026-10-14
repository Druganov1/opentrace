// Command redirtest makes one HTTPS request after a delay, so the engine can be
// started with -redirect-pid pointing at it. Used to verify transparent
// interception without enabling it machine-wide.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

func main() {
	delay := flag.Duration("delay", 8*time.Second, "wait before making the request")
	url := flag.String("url", "https://example.com/", "URL to fetch")
	caFile := flag.String("ca", "", "root CA PEM to trust")
	flag.Parse()

	fmt.Printf("pid=%d\n", os.Getpid())
	os.Stdout.Sync()

	time.Sleep(*delay)

	tr := &http.Transport{}
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			fmt.Println("ca read failed:", err)
			os.Exit(1)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		pool.AppendCertsFromPEM(pem)
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}

	client := &http.Client{Transport: tr, Timeout: 20 * time.Second}
	resp, err := client.Get(*url)
	if err != nil {
		fmt.Println("request failed:", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	fmt.Printf("status=%d bytes=%d\n", resp.StatusCode, len(body))
}
