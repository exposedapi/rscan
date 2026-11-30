// Command rscan-testapp starts the built-in practice target, used to verify the scanner's detection ability and its false-positive rate.
//
// The practice target holds both real vulnerabilities and endpoints whose protection is done correctly. The scanner should find all of the former,
// while staying silent on the latter. Looking at the detection rate without looking at the false-positive rate is meaningless.
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/r1s1226/rscan/internal/testapp"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:18080", "listen address")
	flag.Parse()

	app := testapp.New()
	srv := &http.Server{
		Addr:              *addr,
		Handler:           app,
		ReadHeaderTimeout: 10 * time.Second,
	}

	fmt.Printf("practice target started: http://%s/\n\n", *addr)
	fmt.Println("known vulnerabilities:")
	for _, v := range testapp.Expected() {
		fmt.Printf("  %-5s %-22s parameter %-6s  %s\n", v.Method, v.Path, v.Param, v.Comment)
	}
	fmt.Println("  GET   /comments        Stored, the write point is the text parameter of POST /comment")
	fmt.Println("  GET   /dom             DOM, location.hash flows into innerHTML")
	fmt.Println("\nthe following endpoints have correct protection, a vulnerability reported on them is a false positive:")
	for _, p := range testapp.SafePaths() {
		fmt.Printf("  %s\n", p)
	}
	fmt.Println("\nthe following endpoints are destructive, the scanner should not visit them:")
	fmt.Println("  /logout, /account/delete")
	fmt.Println()

	log.Fatal(srv.ListenAndServe())
}
