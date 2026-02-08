package main

import (
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"

	"sorp/internal/policy"
	"sorp/internal/sorp"
)

func main() {
	listen := flag.String("listen", ":8080", "listen address")
	pubkeyPath := flag.String("pubkey", "", "ed25519 public key PEM (raw 32-byte key PEM for v0)")
	recipient := flag.String("recipient", "", "expected recipient identity (optional)")
	flag.Parse()

	if *pubkeyPath == "" {
		fmt.Println("missing --pubkey")
		os.Exit(2)
	}

	pub, err := sorp.LoadEd25519PublicKeyFromPEM(*pubkeyPath)
	if err != nil {
		log.Fatalf("load pubkey: %v", err)
	}
	rc := sorp.NewReplayCache()

	pol := policy.Allowlist{AllowedCaps: map[string]bool{
		"dns.read":       true,
		"mcp.tool:whois": true,
		"inventory.read": true,
		// deny everything else by default
	}}

	http.HandleFunc("/ingest", func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()

		var env sorp.Envelope
		if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}

		// Verify envelope
		if err := sorp.VerifyEnvelope(ed25519.PublicKey(pub), rc, &env, *recipient); err != nil {
			log.Printf("DENY verify msg_id=%s sender=%s cap=%s err=%v", env.MsgID, env.Sender, env.Cap, err)
			http.Error(w, "deny: "+err.Error(), http.StatusUnauthorized)
			return
		}

		// Policy check
		dec := pol.Eval(env.Sender, env.Recipient, env.Intent, env.Cap, env.Risk)
		if !dec.Allow {
			log.Printf("DENY policy msg_id=%s sender=%s cap=%s reason=%s", env.MsgID, env.Sender, env.Cap, dec.Reason)
			http.Error(w, "deny: "+dec.Reason, http.StatusForbidden)
			return
		}

		log.Printf("ALLOW msg_id=%s sender=%s recipient=%s intent=%s cap=%s", env.MsgID, env.Sender, env.Recipient, env.Intent, env.Cap)
		w.Header().Set("content-type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "msg_id": env.MsgID})
	})

	log.Printf("SORP gateway listening on %s", *listen)
	log.Fatal(http.ListenAndServe(*listen, nil))
}
