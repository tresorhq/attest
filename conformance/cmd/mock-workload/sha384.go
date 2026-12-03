package main

import "crypto/sha512"

func sha384sum(b []byte) []byte {
	h := sha512.New384()
	h.Write(b)
	return h.Sum(nil)
}
