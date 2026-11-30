package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/r1s1226/rscan/internal/verify"
	"github.com/r1s1226/rscan/internal/web"
	"github.com/spf13/cobra"
)

// newServeCmd returns the subcommand that starts the local web interface.
func newServeCmd() *cobra.Command {
	var port int
	var noOpen bool
	var dataDir string

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "start the local web interface",
		Long: "Start rscan's graphical interface on this machine.\n\n" +
			"The scan always runs on this machine and the requests go out from your own IP --\n" +
			"bounty programs often require the scan source IP to be registered, which a hosted scanner cannot do.\n\n" +
			"The service listens on the loopback address only. To use it from another machine, wrap it in an SSH tunnel yourself,\n" +
			"do not expose the port directly: the scanner can send requests to any target, so exposing it is the same as opening a proxy.",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if dataDir == "" {
				dataDir = defaultDataDir()
			}
			srv := web.NewServer(dataDir)

			// Scans that were killed in the past leave browser user directories behind in the system temp directory (a few hundred MB each),
			// and enough of them can fill up the C: drive. On startup, clear in the background the ones no browser is using, without slowing the startup down.
			go func() {
				if n := verify.SweepStaleProfiles(); n > 0 {
					fmt.Fprintf(os.Stderr, "cleaned up %d leftover browser temp directories\n", n)
				}
			}()

			ln, err := web.Listen(port)
			if err != nil {
				return fmt.Errorf("listening on port %d failed: %w", port, err)
			}
			addr := fmt.Sprintf("http://127.0.0.1:%d/?token=%s",
				ln.Addr().(*net.TCPAddr).Port, srv.Token())

			fmt.Fprintf(os.Stderr, "the rscan interface has started\n\n  %s\n\n", addr)
			fmt.Fprintf(os.Stderr, "data directory: %s\n", dataDir)
			fmt.Fprintf(os.Stderr, "memory cap: %s (adjustable with --mem-limit)\n", formatSize(memLimitInEffect))
			fmt.Fprintf(os.Stderr, "Press Ctrl+C to finish.\n\n")

			if !noOpen {
				// Failing to open the browser is not fatal, the URL is printed above already.
				go func() {
					time.Sleep(200 * time.Millisecond)
					_ = openBrowser(addr)
				}()
			}

			hs := &http.Server{
				Handler:           srv.Handler(),
				ReadHeaderTimeout: 10 * time.Second,
			}
			return hs.Serve(ln)
		},
	}
	cmd.Flags().IntVar(&port, "port", 7317, "listen port, 0 means pick one automatically")
	cmd.Flags().BoolVar(&noOpen, "no-open", false, "do not open the browser automatically")
	cmd.Flags().StringVar(&dataDir, "data-dir", "", "the directory where the history and the authorisations are stored")
	return cmd
}

// defaultDataDir returns the directory that holds the scan history and the authorisation information.
func defaultDataDir() string {
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "rscan")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".rscan"
	}
	return filepath.Join(home, ".rscan")
}

// openBrowser does its best to open the system's default browser.
func openBrowser(url string) error {
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		return exec.Command("open", url).Start()
	default:
		return exec.Command("xdg-open", url).Start()
	}
}
