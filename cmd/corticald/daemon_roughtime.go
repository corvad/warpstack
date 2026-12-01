package main

import (
	"errors"
	"fmt"

	"github.com/corvad/warpstack/internal/cortical/roughtime"
	"github.com/corvad/warpstack/internal/cortical/secrets"
)

func runRoughtime(args []string) error {
	usage := errors.New("usage: corticald roughtime <keygen|pubkey [secrets file]>")
	if len(args) == 0 {
		return usage
	}
	switch args[0] {
	case "keygen":
		secret, public, err := roughtime.NewKey()
		if err != nil {
			return err
		}
		fmt.Printf("%s=%s\n", roughtime.SecretName, secret)
		fmt.Printf("# public key %s\n", public)
		return nil
	case "pubkey":
		path := "secrets.local"
		if len(args) > 1 {
			path = args[1]
		}
		sec, err := secrets.Load(path)
		if err != nil {
			return err
		}
		raw := sec[roughtime.SecretName]
		if raw == "" {
			return fmt.Errorf("%s has no %s", path, roughtime.SecretName)
		}
		key, err := roughtime.ParseKey(raw)
		if err != nil {
			return err
		}
		fmt.Println(roughtime.PublicKey(key))
		return nil
	}
	return usage
}
