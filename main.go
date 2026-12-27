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
	"log"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type StripeEvent struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	Data struct {
		Object struct {
			ID            string `json:"id"`
			CustomerEmail string `json:"customer_email"`
			PaymentStatus string `json:"payment_status"`
		} `json:"object"`
	} `json:"data"`
}

var (
	upstashURL      = os.Getenv("UPSTASH_REDIS_REST_URL")
	upstashToken    = os.Getenv("UPSTASH_REDIS_REST_TOKEN")
	webhookSecret   = os.Getenv("STRIPE_WEBHOOK_SECRET")
	stripeSecretKey = os.Getenv("STRIPE_SECRET_KEY")

	quotaMonthly = 5000 // appels par mois par clé
	httpClient   = &http.Client{Timeout: 5 * time.Second}
)

const (
	paymentLink = "https://buy.stripe.com/dRm7sMg7D13C5wQ3AC7bW09"
	publicURL   = "https://serveurt-publiques-payant-1.onrender.com"
	keyTTL      = "2678400" // 31 jours
	sessTTL     = "3600"    // 1 heure pour affichage /merci
)

// --- Redis ---

func redisCmd(args ...string) (string, error) {
	if upstashURL == "" || upstashToken == "" {
		return "", fmt.Errorf("upstash non configuré")
	}
	body, _ := json.Marshal(args)
	req, _ := http.NewRequest("POST", upstashURL, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+upstashToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("redis http %d", resp.StatusCode)
	}
	data, _ := io.ReadAll(resp.Body)
	var res struct {
		Result interface{} `json:"result"`
		Error  string      `json:"error"`
	}
	if err := json.Unmarshal(data, &res); err != nil {
		return "", err
	}
	if res.Error != "" {
		return "", fmt.Errorf("redis: %s", res.Error)
	}
	switch v := res.Result.(type) {
	case nil:
		return "", nil
	case string:
		return v, nil
	case float64:
		return strconv.FormatInt(int64(v), 10), nil
	case bool:
		return strconv.FormatBool(v), nil
	default:
		return fmt.Sprintf("%v", v), nil
	}
}

func hashKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// saveKey stocke le HASH de la clé (pour l'auth) + la clé en clair
// uniquement avec un TTL court pour l'affichage sur /merci.
func saveKey(plainKey, sessionID, email, eventID string) error {
	h := hashKey(plainKey)
	if _, err := redisCmd("SET", "key:"+h, "1", "EX", keyTTL); err != nil {
		return err
	}
	if sessionID != "" {
		if _, err := redisCmd("SET", "sess:"+sessionID, plainKey, "EX", sessTTL); err != nil {
			return err
		}
	}
	if email != "" {
		_, _ = redisCmd("SET", "email:"+h, email, "EX", keyTTL)
	}
	_, _ = redisCmd("SET", "usage:"+h, "0", "EX", keyTTL)
	if eventID != "" {
		_, _ = redisCmd("SET", "evt:"+eventID, "1", "EX", "86400")
	}
	return nil
}

// --- Sécurité / helpers ---

func generateKey() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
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
		switch kv[0] {
		case "t":
			timestamp = kv[1]
		case "v1":
			sigs = append(sigs, kv[1])
		}
	}
	if timestamp == "" || len(sigs) == 0 {
		return false
	}
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return false
	}
	// tolérance anti-replay : 5 minutes
	if time.Since(time.Unix(ts, 0)) > 5*time.Minute {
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

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		log.Printf("writeJSON: %v", err)
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// --- Rate limiting simple en mémoire (par IP) ---

var (
	rateMu  sync.Mutex
	rateMap = map[string][]time.Time{}
)

func rateLimit(ip string, max int, window time.Duration) bool {
	rateMu.Lock()
	defer rateMu.Unlock()
	now := time.Now()
	cutoff := now.Add(-window)
	recent := rateMap[ip][:0]
	for _, t := range rateMap[ip] {
		if t.After(cutoff) {
			recent = append(recent, t)
		}
	}
	if len(recent) >= max {
		rateMap[ip] = recent
		return false
	}
	rateMap[ip] = append(recent, now)
	return true
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	return strings.Split(r.RemoteAddr, ":")[0]
}

// --- Middlewares ---

func recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if err := recover(); err != nil {
				log.Printf("PANIC %s %s: %v", r.Method, r.URL.Path, err)
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func corsHeaders(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
}

// authMiddleware vérifie la clé, applique le quota, et passe le HASH
// de la clé au handler (les handlers n'ont pas besoin de la clé en clair).
func authMiddleware(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		corsHeaders(w)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}

		key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if key == "" {
			key = r.URL.Query().Get("key")
		}
		key = strings.TrimSpace(key)
		if key == "" {
			writeError(w, http.StatusUnauthorized, "clé API manquante")
			return
		}

		h := hashKey(key)
		valid, err := redisCmd("GET", "key:"+h)
		if err != nil {
			log.Printf("redis get key: %v", err)
			writeError(w, http.StatusServiceUnavailable, "service indisponible")
			return
		}
		if valid != "1" {
			writeError(w, http.StatusUnauthorized,
				"clé invalide. Achetez une clé sur "+paymentLink)
			return
		}

		// Quota mensuel
		usageStr, _ := redisCmd("GET", "usage:"+h)
		usage, _ := strconv.Atoi(usageStr)
		if usage >= quotaMonthly {
			writeError(w, http.StatusTooManyRequests,
				fmt.Sprintf("quota mensuel dépassé (%d appels)", quotaMonthly))
			return
		}
		newUsage, _ := redisCmd("INCR", "usage:"+h)
		w.Header().Set("X-Usage", newUsage)
		w.Header().Set("X-Quota", strconv.Itoa(quotaMonthly))

		next(w, r, h)
	}
}

// --- Vérification Stripe pour /merci ---

func verifyStripeSessionPaid(sessionID string) (bool, error) {
	if stripeSecretKey == "" {
		return false, fmt.Errorf("stripe non configuré")
	}
	req, _ := http.NewRequest("GET",
		"https://api.stripe.com/v1/checkout/sessions/"+url.PathEscape(sessionID), nil)
	req.SetBasicAuth(stripeSecretKey, "")
	resp, err := httpClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return false, fmt.Errorf("stripe http %d", resp.StatusCode)
	}
	var s struct {
		PaymentStatus string `json:"payment_status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
		return false, err
	}
	return s.PaymentStatus == "paid", nil
}

// --- main ---

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "4221"
	}
	if webhookSecret == "" {
		log.Println("⚠️  STRIPE_WEBHOOK_SECRET manquant : /webhook refusera toutes les requêtes")
	}
	if stripeSecretKey == "" {
		log.Println("⚠️  STRIPE_SECRET_KEY manquant : /merci ne pourra pas vérifier les paiements")
	}
	if upstashURL == "" || upstashToken == "" {
		log.Println("⚠️  UPSTASH non configuré : aucune clé ne pourra être créée")
	}

	mux := http.NewServeMux()

	// Santé Render
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	})

	// Page d'accueil
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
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
</style></head><body><div class="container">
<h1>🚀 API Toolkit Payante</h1>
<p>Accédez à des outils développeur en temps réel via une API simple.</p>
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
<li><code>GET /api/password?length=16</code></li>
<li><code>GET /api/hash?text=hello</code></li>
<li><code>GET /api/analyze?text=...&gt;</code></li>
<li><code>GET /api/ip</code></li>
<li><code>GET /api/weather?city=Paris</code></li>
<li><code>GET /api/quote</code></li>
</ul>
<pre>curl -H "Authorization: Bearer sk_VOTRE_CLE" %s/api</pre>
</div></div></body></html>`, paymentLink, publicURL)
	})

	// /api
	mux.HandleFunc("/api", authMiddleware(func(w http.ResponseWriter, r *http.Request, keyHash string) {
		usage, _ := redisCmd("GET", "usage:"+keyHash)
		writeJSON(w, 200, map[string]interface{}{
			"status":  "ok",
			"message": "Bienvenue sur l'API payante !",
			"usage":   usage,
			"quota":   quotaMonthly,
		})
	}))

	// /api/password
	mux.HandleFunc("/api/password", authMiddleware(func(w http.ResponseWriter, r *http.Request, _ string) {
		length := 16
		if l := r.URL.Query().Get("length"); l != "" {
			if n, err := strconv.Atoi(l); err == nil {
				length = n
			}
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
	mux.HandleFunc("/api/hash", authMiddleware(func(w http.ResponseWriter, r *http.Request, _ string) {
		text := r.URL.Query().Get("text")
		sum := sha256.Sum256([]byte(text))
		writeJSON(w, 200, map[string]string{
			"text":   text,
			"sha256": hex.EncodeToString(sum[:]),
		})
	}))

	// /api/analyze
	mux.HandleFunc("/api/analyze", authMiddleware(func(w http.ResponseWriter, r *http.Request, _ string) {
		text := r.URL.Query().Get("text")
		words := len(strings.Fields(text))
		chars := len([]rune(text))
		writeJSON(w, 200, map[string]interface{}{
			"words":            words,
			"characters":       chars,
			"reading_time_sec": words * 60 / 200,
		})
	}))

	// /api/ip
	mux.HandleFunc("/api/ip", authMiddleware(func(w http.ResponseWriter, r *http.Request, _ string) {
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
	mux.HandleFunc("/api/weather", authMiddleware(func(w http.ResponseWriter, r *http.Request, _ string) {
		city := strings.TrimSpace(r.URL.Query().Get("city"))
		if city == "" {
			city = "Paris"
		}
		// Échappement URL (pas html) pour éviter l'injection de chemin
		escapedCity := url.PathEscape(city)
		resp, err := httpClient.Get("https://wttr.in/" + escapedCity + "?format=3")
		if err != nil {
			writeError(w, 502, "météo indisponible")
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			writeError(w, 502, "météo indisponible")
			return
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		writeJSON(w, 200, map[string]string{
			"city":    html.EscapeString(city),
			"weather": strings.TrimSpace(string(b)),
		})
	}))

	// /api/quote
	mux.HandleFunc("/api/quote", authMiddleware(func(w http.ResponseWriter, r *http.Request, _ string) {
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
	mux.HandleFunc("/webhook", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if webhookSecret == "" {
			log.Println("webhook: STRIPE_WEBHOOK_SECRET non configuré")
			http.Error(w, "server misconfigured", http.StatusInternalServerError)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20)) // 1 MB max
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if !verifySignature(body, r.Header.Get("Stripe-Signature"), webhookSecret) {
			log.Println("webhook: signature invalide")
			http.Error(w, "invalid signature", http.StatusBadRequest)
			return
		}
		var ev StripeEvent
		if err := json.Unmarshal(body, &ev); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		// Idempotence
		if ev.ID != "" {
			if seen, _ := redisCmd("GET", "evt:"+ev.ID); seen == "1" {
				log.Printf("webhook: événement %s déjà traité", ev.ID)
				w.WriteHeader(http.StatusOK)
				w.Write([]byte("ok"))
				return
			}
		}
		if ev.Type == "checkout.session.completed" {
			key := generateKey()
			if err := saveKey(key, ev.Data.Object.ID, ev.Data.Object.CustomerEmail, ev.ID); err != nil {
				log.Printf("webhook: saveKey error: %v", err)
				http.Error(w, "storage error", http.StatusInternalServerError) // Stripe retry
				return
			}
			log.Printf("webhook: paiement reçu de %s (clé sk_...%s)",
				ev.Data.Object.CustomerEmail, key[len(key)-6:])
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})

	// Page /merci
	mux.HandleFunc("/merci", func(w http.ResponseWriter, r *http.Request) {
		// Anti-leak referer
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")

		// Rate limit : 30 req/min par IP
		if !rateLimit(clientIP(r), 30, time.Minute) {
			http.Error(w, "trop de requêtes, réessayez", http.StatusTooManyRequests)
			return
		}

		sessionID := r.URL.Query().Get("session_id")
		if sessionID == "" {
			http.Error(w, "session_id manquant", http.StatusBadRequest)
			return
		}

		// 1) Vérifier que le paiement est réellement "paid" via l'API Stripe
		paid, err := verifyStripeSessionPaid(sessionID)
		if err != nil {
			log.Printf("merci: verify stripe: %v", err)
			http.Error(w, "vérification impossible, réessayez", http.StatusServiceUnavailable)
			return
		}
		if !paid {
			http.Error(w, "paiement non confirmé", http.StatusPaymentRequired)
			return
		}

		// 2) Récupérer la clé (stockée avec TTL court)
		var key string
		for i := 0; i < 4; i++ {
			key, _ = redisCmd("GET", "sess:"+sessionID)
			if key != "" {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		if key == "" {
			http.Error(w,
				"clé introuvable (déjà affichée ou expirée). Contactez le support.",
				http.StatusNotFound)
			return
		}
		// 3) Supprimer la clé en clair après affichage (one-shot)
		_, _ = redisCmd("DEL", "sess:"+sessionID)

		fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><title>Merci !</title>
<style>body{font-family:system-ui,Arial,sans-serif;background:#0f172a;color:#f8fafc;padding:40px 20px}
.container{max-width:700px;margin:auto}
pre{background:#1e293b;padding:16px;border-radius:8px;color:#facc15;font-size:1.1em}
code{background:#1e293b;padding:2px 6px;border-radius:4px;color:#facc15}</style></head><body>
<div class="container">
<h1>✅ Merci pour votre paiement !</h1>
<p><strong>⚠️ Notez bien cette clé, elle ne sera plus affichée.</strong></p>
<p>Votre clé API :</p>
<pre>%s</pre>
<p>Utilisation : <code>Authorization: Bearer %s</code></p>
<p>Exemple : <code>curl -H "Authorization: Bearer %s" %s/api</code></p>
</div></body></html>`, key, key, key, publicURL)
	})

	server := &http.Server{
		Addr:              "0.0.0.0:" + port,
		Handler:           recoverMiddleware(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	log.Printf("Serveur lancé sur le port %s", port)
	if err := server.ListenAndServe(); err != nil {
		log.Fatalf("Erreur serveur: %v", err)
	}
}
