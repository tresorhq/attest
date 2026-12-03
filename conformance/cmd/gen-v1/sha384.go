package main

import "crypto/sha512"

func sha384New() interface {
	Write([]byte) (int, error)
	Sum([]byte) []byte
} {
	return sha512.New384()
}
