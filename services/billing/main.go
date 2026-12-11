// Billing service: signs invoices before sending them to insurers.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"log"
)

func main() {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("billing signing key ready (%d bits)", key.N.BitLen())
}
