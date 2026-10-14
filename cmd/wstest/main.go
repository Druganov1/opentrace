// Command wstest performs a minimal WebSocket client handshake, sends one text
// frame and prints the echo. Used to verify WebSocket capture.
package main

import (
	"bufio"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"
)

func main() {
	target := flag.String("url", "wss://ws.postman-echo.com/raw", "WebSocket URL")
	delay := flag.Duration("delay", 8*time.Second, "wait before connecting")
	msg := flag.String("msg", "hello from opentrace", "message to send")
	flag.Parse()

	fmt.Printf("pid=%d\n", os.Getpid())
	os.Stdout.Sync()
	time.Sleep(*delay)

	u, err := url.Parse(*target)
	if err != nil {
		fmt.Println("bad url:", err)
		os.Exit(1)
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		host += ":443"
	}

	conn, err := tls.Dial("tcp", host, &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12})
	if err != nil {
		fmt.Println("dial failed:", err)
		os.Exit(1)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))

	keyBytes := make([]byte, 16)
	rand.Read(keyBytes)
	key := base64.StdEncoding.EncodeToString(keyBytes)

	path := u.Path
	if path == "" {
		path = "/"
	}
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", path, u.Host, key)
	if _, err := conn.Write([]byte(req)); err != nil {
		fmt.Println("handshake write failed:", err)
		os.Exit(1)
	}

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		fmt.Println("handshake read failed:", err)
		os.Exit(1)
	}
	if !strings.Contains(statusLine, "101") {
		fmt.Println("unexpected handshake:", strings.TrimSpace(statusLine))
		os.Exit(1)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			fmt.Println("handshake read failed:", err)
			os.Exit(1)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	fmt.Println("handshake ok")

	if err := writeFrame(conn, []byte(*msg)); err != nil {
		fmt.Println("send failed:", err)
		os.Exit(1)
	}
	payload, err := readFrame(br)
	if err != nil {
		fmt.Println("receive failed:", err)
		os.Exit(1)
	}
	fmt.Printf("echo: %s\n", string(payload))
}

// writeFrame sends a masked text frame, as a client must.
func writeFrame(w io.Writer, payload []byte) error {
	header := []byte{0x81}
	n := len(payload)
	switch {
	case n < 126:
		header = append(header, byte(0x80|n))
	case n < 65536:
		header = append(header, 0x80|126, byte(n>>8), byte(n))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		header = append(header, 0x80|127)
		header = append(header, ext[:]...)
	}
	var mask [4]byte
	rand.Read(mask[:])
	header = append(header, mask[:]...)

	masked := make([]byte, n)
	for i := 0; i < n; i++ {
		masked[i] = payload[i] ^ mask[i%4]
	}
	if _, err := w.Write(header); err != nil {
		return err
	}
	_, err := w.Write(masked)
	return err
}

// readFrame reads one frame from the server.
func readFrame(br *bufio.Reader) ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return nil, err
	}
	n := int64(h[1] & 0x7f)
	if n == 126 {
		var e [2]byte
		if _, err := io.ReadFull(br, e[:]); err != nil {
			return nil, err
		}
		n = int64(binary.BigEndian.Uint16(e[:]))
	} else if n == 127 {
		var e [8]byte
		if _, err := io.ReadFull(br, e[:]); err != nil {
			return nil, err
		}
		n = int64(binary.BigEndian.Uint64(e[:]))
	}
	if h[1]&0x80 != 0 {
		var mask [4]byte
		if _, err := io.ReadFull(br, mask[:]); err != nil {
			return nil, err
		}
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(br, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
