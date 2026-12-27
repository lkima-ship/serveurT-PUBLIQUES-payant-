package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math/big"
	"net/http"
	"os"
	"strings"
	"time"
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

var (
	upstashURL   = os.Getenv("UPSTASH_REDIS_REST_URL")
	upstashToken = os.Getenv("UPSTASH_REDIS_REST_TOKEN")
)

const paymentLink = "https://buy.stripe.com/dRm7sMg7D13C5wQ3AC7bW09"

// Commande REST Upstash Redis
func redisCmd(args ...string) (string, error) {
	if upstashURL == "" || upstashToken == "" {
		return "", fmt.Errorf("upstash non configure")
	}
	body, _ := json.Marshal(args)
	req, _ := http.NewRequest("POST", upstashURL, bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Bearer "+upstashToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var res struct {
		Result interface{} `json:"result"`
	}
	json.Unmarshal(data, &res)
	if res.Result == nil {
		return "", nil
	}
	return fmt.Sprintf("%v", res.Result), nil
}

func saveKey(key, sessionID, email string) {
	redisCmd("SET", "key:"+key, "1")
	if sessionID != "" {
		redisCmd("SET", "sess:"+sessionID, key)
	}
	redisCmd("SET", "email:"+key, email)
	redisCmd("SET", "usage:"+key, "0")
}

func isValidKey(key string) bool {
	if key == "" {
		return false
	}
	v, err := redisCmd("GET", "key:"+key)
	return err == nil && v == "1"
}

func incrementUsage(key string) string {
	v, _ := redisCmd("INCR", "usage:"+key)
	return v
}

func getKeyBySession(sessionID string) string {
	if sessionID == "" {
		return ""
	}
	v, _ := redisCmd("GET", "sess:"+sessionID)
	return v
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

// Middleware d'authentification pour /api
func authMiddleware(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}

		key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if key == "" {
			key = r.URL.Query().Get("key")
		}
		key = strings.TrimSpace(key)

		if !isValidKey(key) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"401 Unauthorized","message":"Cle API invalide. Achetez une cle sur ` + paymentLink + `"}`))
			return
		}

		next(w, r, key)
	}
}

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "4221"
	}
	webhookSecret := os.Getenv("STRIPE_WEBHOOK_SECRET")

	// Santé Render
	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	})

	// Page d'accueil publique (vente + documentation)
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>API Payante - Outils Développeur</title>
<style>
body{font-family:system-ui,Arial,sans-serif;background:#0f172a;color:#f8fafc;margin:0;padding:40px 20px;line-height:1.6}
.container{max-width:820px;margin:auto}
h1{color:#38bdf8;margin-bottom:8px}
.card{background:#1e293b;padding:24px;border-radius:12px;margin:20px 0}
a.btn{display:inline-block;background:#6366f1;color:white;padding:12px 22px;border-radius:8px;text-decoration:none;font-weight:bold}
code{background:#0f172a;padding:2px 6px;border-radius:4px;color:#facc15}
pre{background:#0f172a;padding:14px;border-radius:8px;overflow:auto}
</style>
</head>
<body>
<div class="container">
<h1>🚀 API Toolkit Payante</h1>
<p>Accédez à des outils développeur et données en temps réel via une API simple.</p>
<div class="card">
<h2>💳 Abonnement : 10 € / mois</h2>
<p>Après paiement, votre clé API <code>sk_...</code> s'affiche automatiquement.</p>
<a class="btn" href="%s" target="_blank">Payer et obtenir ma clé API</a>
</div>
<div class="card">
<h2>📚 Documentation</h2>
<p>Envoyez votre clé dans l'en-tête : <code>Authorization: Bearer sk_...</code></p>
<ul>
<li><code>GET /api</code> — Statut + compteur d'utilisation</li>
<li><code>GET /api/password?length=16</code> — Générateur de mot de passe sécurisé</li>
<li><code>GET /api/hash?text=hello</code> — Hash SHA-256</li>
<li><code>GET /api/analyze?text=Bonjour%20le%20monde</code> — Analyse de texte</li>
<li><code>GET /api/ip</code> — Infos IP et requête</li>
<li><code>GET /api/weather?city=Paris</code> — Météo actuelle</li>
<li><code>GET /api/quote</code> — Citation aléatoire</li>
</ul>
<pre>curl -H "Authorization: Bearer sk_VOTRE_CLE" %s/api</pre>
</div>
</div>
</body>
</html>`, paymentLink, "https://serveurt-publiques-payant-1.onrender.com")
	})

	// Route /api principale
	http.HandleFunc("/api", authMiddleware(func(w http.ResponseWriter, r *http.Request, key string) {
		usage := incrementUsage(key)
		writeJSON(w, 200, map[string]interface{}{
			"status":  "ok",
			"message": "Bienvenue sur l'API payante !",
			"usage":   usage,
		})
	}))

	// /api/password
	http.HandleFunc("/api/password", authMiddleware(func(w http.ResponseWriter, r *http.Request, key string) {
		incrementUsage(key)
		length := 16
		if l := r.URL.Query().Get("length"); l != "" {
			fmt.Sscanf(l, "%d", &length)
		}
		if length < 6 {
			length = 6
		}
		if length > 64 {
			length = 64
		}
		const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+"
		out := make([]byte, length)
		for i := range out {
			n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
			out[i] = chars[n.Int64()]
		}
		writeJSON(w, 200, map[string]string{"password": string(out)})
	}))

	// /api/hash
	http.HandleFunc("/api/hash", authMiddleware(func(w http.ResponseWriter, r *http.Request, key string) {
		incrementUsage(key)
		text := r.URL.Query().Get("text")
		sum := sha256.Sum256([]byte(text))
		writeJSON(w, 200, map[string]string{
			"text":   text,
			"sha256": hex.EncodeToString(sum[:]),
		})
	}))

	// /api/analyze
	http.HandleFunc("/api/analyze", authMiddleware(func(w http.ResponseWriter, r *http.Request, key string) {
		incrementUsage(key)
		text := r.URL.Query().Get("text")
		words := len(strings.Fields(text))
		chars := len([]rune(text))
		readSec := words * 60 / 200
		writeJSON(w, 200, map[string]interface{}{
			"words":             words,
			"characters":        chars,
			"reading_time_sec":  readSec,
		})
	}))

	// /api/ip
	http.HandleFunc("/api/ip", authMiddleware(func(w http.ResponseWriter, r *http.Request, key string) {
		incrementUsage(key)
		ip := r.Header.Get("X-Forwarded-For")
		if ip == "" {
			ip = r.RemoteAddr
		}
		writeJSON(w, 200, map[string]string{
			"ip":         ip,
			"user_agent": r.UserAgent(),
			"method":     r.Method,
		})
	}))

	// /api/weather
	http.HandleFunc("/api/weather", authMiddleware(func(w http.ResponseWriter, r *http.Request, key string) {
		incrementUsage(key)
		city := html.EscapeString(strings.TrimSpace(r.URL.Query().Get("city")))
		if city == "" {
			city = "Paris"
		}
		resp, err := http.Get("https://wttr.in/" + city + "?format=3")
		if err != nil {
			writeJSON(w, 502, map[string]string{"error": "meteo indisponible"})
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		writeJSON(w, 200, map[string]string{"city": city, "weather": strings.TrimSpace(string(b))})
	}))

	// /api/quote
	http.HandleFunc("/api/quote", authMiddleware(func(w http.ResponseWriter, r *http.Request, key string) {
		incrementUsage(key)
		quotes := []string{
			"Le succès, c'est tomber sept fois et se relever huit.",
			"Un bon programme est celui qui est simple à lire.",
			"Fais de ton mieux jusqu'à ce que tu saches mieux.",
			"L'automatisation libère le temps pour créer.",
			"Chaque ligne de code est un investissement.",
		}
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(quotes))))
		writeJSON(w, 200, map[string]string{"quote": quotes[n.Int64()]})
	}))

	// Webhook Stripe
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
			saveKey(key, ev.Data.Object.ID, ev.Data.Object.CustomerEmail)
			fmt.Println("PAIEMENT RECU de:", ev.Data.Object.CustomerEmail)
			fmt.Println("NOUVELLE CLE API:", key)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})

	// Page /merci
	http.HandleFunc("/merci", func(w http.ResponseWriter, r *http.Request) {
		sessionID := r.URL.Query().Get("session_id")
		var key string
		for i := 0; i < 6; i++ {
			key = getKeyBySession(sessionID)
			if key != "" {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if key == "" {
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte("<h1>Cle introuvable</h1><p>Attendez 5 secondes et actualisez la page.</p>"))
			return
		}
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, "<h1>Merci pour votre paiement !</h1><p>Votre cle API est :</p><pre><b>%s</b></pre><p>Utilisez : <code>Authorization: Bearer %s</code></p>", key, key)
	})

	fmt.Println("Serveur lance sur le port", port)
	if err := http.ListenAndServe("0.0.0.0:"+port, nil); err != nil {
		fmt.Println("Erreur serveur:", err)
	}
}
