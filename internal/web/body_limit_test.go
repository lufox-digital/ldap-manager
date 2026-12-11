package web

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"github.com/netresearch/ldap-manager/internal/options"
)

// startBodyLimitApp serves createFiberApp with the Lufox brand and one
// POST route that echoes the form field "x", on a real TCP listener: the
// defect only shows on a connection the server closes.
func startBodyLimitApp(t *testing.T) string {
	t.Helper()

	f := createFiberApp(&options.Opts{
		TrustedProxies: options.DefaultTrustedProxies,
		UIBrand:        options.UIBrandLufox,
	})
	f.Post("/echo", func(c fiber.Ctx) error {
		return c.SendString(c.FormValue("x"))
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = f.Listener(ln, fiber.ListenConfig{DisableStartupMessage: true}) }()
	t.Cleanup(func() { _ = f.Shutdown() })

	return ln.Addr().String()
}

// rawPost sends a POST to /echo the way a browser does: the body follows
// the headers without waiting for 100-continue, in pieces, so the client
// is still sending when an early answer arrives. Then it reads the
// response. Write errors are ignored: a server that closed the connection
// shows up when the response is read.
func rawPost(t *testing.T, addr, header, body string) *http.Response {
	t.Helper()

	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	head := "POST /echo HTTP/1.1\r\nHost: " + addr + "\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\n" + header + "\r\n"
	if _, err := io.WriteString(conn, head); err != nil {
		t.Fatalf("write request head: %v", err)
	}
	const piece = 16 * 1024
	for len(body) > 0 {
		n := min(piece, len(body))
		if _, err := io.WriteString(conn, body[:n]); err != nil {
			break
		}
		body = body[n:]
		time.Sleep(2 * time.Millisecond)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })

	return resp
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()

	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body (status %d): %v", resp.StatusCode, err)
	}

	return string(b)
}

func chunked(body string) string {
	return fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(body), body)
}

// An oversized body is answered with the app's own 413 page in the
// operator's brand, which needs rejectOversizedBody to run after
// brandMiddleware. Whether a browser receives that page is covered by the
// e2e test TestOversizedFormShowsTheAppErrorPage: this Go client reads the
// early answer even from a connection the server closes.
func TestOversizedBodyGetsTheBrandedErrorPage(t *testing.T) {
	addr := startBodyLimitApp(t)

	for _, size := range []int{bodyLimit + 1, 64 * 1024, 200 * 1024} {
		t.Run(fmt.Sprintf("content-length %d", size), func(t *testing.T) {
			body := "x=" + strings.Repeat("a", size-2)
			resp := rawPost(t, addr, fmt.Sprintf("Content-Length: %d\r\n", len(body)), body)
			page := readBody(t, resp)

			if resp.StatusCode != http.StatusRequestEntityTooLarge {
				t.Fatalf("status %d, want 413", resp.StatusCode)
			}
			for _, want := range []string{"Request not accepted", `data-brand="lufox"`, "</html>"} {
				if !strings.Contains(page, want) {
					t.Errorf("413 page lacks %q", want)
				}
			}
		})
	}

	t.Run("chunked", func(t *testing.T) {
		resp := rawPost(t, addr, "Transfer-Encoding: chunked\r\n",
			chunked("x="+strings.Repeat("a", bodyLimit)))
		page := readBody(t, resp)

		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("status %d, want 413", resp.StatusCode)
		}
		for _, want := range []string{"Request not accepted", `data-brand="lufox"`} {
			if !strings.Contains(page, want) {
				t.Errorf("413 page lacks %q", want)
			}
		}
	})
}

// A body within the limit still reaches the handler whole, sent with a
// length or chunked: the server streams request bodies now.
func TestBodyWithinLimitReachesTheHandler(t *testing.T) {
	addr := startBodyLimitApp(t)
	value := strings.Repeat("b", bodyLimit-2)

	for name, send := range map[string]func() *http.Response{
		"content-length": func() *http.Response {
			return rawPost(t, addr, fmt.Sprintf("Content-Length: %d\r\n", len(value)+2), "x="+value)
		},
		"chunked": func() *http.Response {
			return rawPost(t, addr, "Transfer-Encoding: chunked\r\n", chunked("x="+value))
		},
	} {
		t.Run(name, func(t *testing.T) {
			resp := send()
			got := readBody(t, resp)

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d, want 200", resp.StatusCode)
			}
			if got != value {
				t.Errorf("handler saw %d bytes of x, want %d", len(got), len(value))
			}
		})
	}
}
