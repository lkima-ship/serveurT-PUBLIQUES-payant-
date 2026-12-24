package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
)

type StripeEvent struct {
	Type string `json:"type"`
	Data struct {
		Object struct {
			ID            string `json:"id"`
			CustomerEmail string `json:"customer_email"`
		} `json:"object"`
	} `json:"data"`
}

type Store struct {
	Keys     map[string]bool   `json:"keys"`
	Sessions map[string]string `json:"sessions"`
}

var (
	mu    sync.Mutex
	store = Store{
		Keys:     map[string]bool{},
		Sessions: map[string]string{},
	}
)

func loadStore() {
	data, err := os.ReadFile("data.json")
	if err == nil {
		json.Unmarshal(data, &store)
		if store.Keys == nil {
			store.Keys = map[string]bool{}
		}
		if store.Sessions == nil {
			store.Sessions = map[string]string{}
		}
	}
}

func saveStore() {
	data, _ := json.MarshalIndent(store, "", "  ")
	os.WriteFile("data.json", data, 0644)
}

func generateKey() string {
	b := make([]byte, 16)
	rand.Read(b)
	return "sk_" + hex.EncodeToString(b)
}

func verifySignature(payload []byte, sigHeader, secret string) bool {
	var timestamp string
	var sigs []string
	for _, part := range strings.Split(sigHeader, ",") {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		if kv[0] == "t" {
			timestamp = kv[1]
		} else if kv[0] == "v1" {
			sigs = append(sigs, kv[1])
		}
	}
	if timestamp == "" || len(sigs) == 0 {
		return false
	}
	signedPayload := timestamp + "." + string(payload)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signedPayload))
	expected := hex.EncodeToString(mac.Sum(nil))
	for _, s := range sigs {
		if subtle.ConstantTimeCompare([]byte(s), []byte(expected)) == 1 {
			return true
		}
	}
	return false
}

func main() {
	loadStore()

	port := os.Getenv("PORT")
	if port == "" {
		port = "4221"
	}
	webhookSecret := os.Getenv("STRIPE_WEBHOOK_SECRET")

	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	})

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		auth := r.Header.Get("Authorization")
		token := strings.TrimPrefix(auth, "Bearer ")

		mu.Lock()
		valid := token != "" && store.Keys[token]
		mu.Unlock()

		if !valid {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte("401 Unauthorized\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("200 OK - Bienvenue sur l'API payante !\n"))
	})

	http.HandleFunc("/webhook", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}

		if webhookSecret != "" {
			sig := r.Header.Get("Stripe-Signature")
			if !verifySignature(body, sig, webhookSecret) {
				w.WriteHeader(http.StatusBadRequest)
				w.Write([]byte("Signature invalide\n"))
				return
			}
		}

		var ev StripeEvent
		if err := json.Unmarshal(body, &ev); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		if ev.Type == "checkout.session.completed" {
			key := generateKey()

			mu.Lock()
			store.Keys[key] = true
			if ev.Data.Object.ID != "" {
				store.Sessions[ev.Data.Object.ID] = key
			}
			saveStore()
			mu.Unlock()

			fmt.Println("PAIEMENT RECU de:", ev.Data.Object.CustomerEmail)
			fmt.Println("NOUVELLE CLE API:", key)
		}

		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})

	http.HandleFunc("/merci", func(w http.ResponseWriter, r *http.Request) {
		sessionID := r.URL.Query().Get("session_id")

		mu.Lock()
		key := store.Sessions[sessionID]
		mu.Unlock()

		w.Header().Set("Content-Type", "text/html; charset=utf-8")

		if key == "" {
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte("<h1>Cle introuvable</h1><p>Attendez 5 secondes et actualisez la page.</p>"))
			return
		}

		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, "<h1>Merci pour votre paiement !</h1><p>Votre cle API est :</p><pre><b>%s</b></pre>", key)
	})

	fmt.Println("Serveur lance sur le port", port)
	if err := http.ListenAndServe("0.0.0.0:"+port, nil); err != nil {
		fmt.Println("Erreur serveur:", err)
	}
}
