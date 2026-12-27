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
	keyTTL      = "2678400" // 31 jours
	sessTTL     = "3600"    // 1 heure pour affichage /merci
)

var publicURL = func() string {
	if u := strings.TrimRight(os.Getenv("BASE_URL"), "/"); u != "" {
		return u
	}
	return "https://serveur-t-publiques-payant.onrender.com"
}()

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

// --- Page d'accueil ---

const landingTemplate = `<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>API Payante — Outils Développeur Instantanés</title>
<style>
  :root{
    --bg:#070b14; --card:#0f172a; --border:#1e293b; --text:#e2e8f0;
    --muted:#94a3b8; --accent:#6366f1; --accent2:#22d3ee; --success:#10b981;
  }
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:Inter,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);line-height:1.6}
  .glow{position:fixed;inset:0;pointer-events:none;background:radial-gradient(600px circle at 20% 10%,rgba(99,102,241,.18),transparent 60%),radial-gradient(600px circle at 80% 30%,rgba(34,211,238,.12),transparent 60%);z-index:0}
  .wrap{position:relative;z-index:1;max-width:1120px;margin:0 auto;padding:0 24px}
  nav{display:flex;justify-content:space-between;align-items:center;padding:22px 0;border-bottom:1px solid var(--border)}
  .brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:1.1rem}
  .dot{width:10px;height:10px;border-radius:50%;background:linear-gradient(135deg,var(--accent),var(--accent2))}
  .nav-links{display:flex;gap:22px;font-size:.92rem;color:var(--muted)}
  .nav-links a{color:inherit;text-decoration:none}
  .nav-links a:hover{color:#fff}
  .hero{padding:72px 0 50px;text-align:center}
  .badge{display:inline-flex;align-items:center;gap:8px;background:rgba(99,102,241,.12);border:1px solid rgba(99,102,241,.35);color:#c7d2fe;padding:6px 14px;border-radius:999px;font-size:.82rem;margin-bottom:20px}
  h1{font-size:clamp(2rem,5vw,3.2rem);line-height:1.15;letter-spacing:-.02em;margin-bottom:18px}
  h1 span{background:linear-gradient(90deg,#818cf8,#22d3ee);-webkit-background-clip:text;background-clip:text;color:transparent}
  .sub{max-width:650px;margin:0 auto 30px;color:var(--muted);font-size:1.05rem}
  .cta-row{display:flex;justify-content:center;gap:14px;flex-wrap:wrap}
  .btn{display:inline-flex;align-items:center;justify-content:center;padding:14px 26px;border-radius:12px;font-weight:600;font-size:.98rem;border:none;cursor:pointer;text-decoration:none;transition:.2s}
  .btn-primary{background:linear-gradient(135deg,var(--accent),#4f46e5);color:#fff;box-shadow:0 8px 30px rgba(99,102,241,.35)}
  .btn-primary:hover{transform:translateY(-2px);filter:brightness(1.08)}
  .btn-ghost{background:transparent;border:1px solid var(--border);color:var(--text)}
  .btn-ghost:hover{border-color:#475569;background:rgba(255,255,255,.03)}
  .codebox{max-width:760px;margin:42px auto 0;background:#0b1120;border:1px solid var(--border);border-radius:14px;overflow:hidden;text-align:left}
  .codehead{display:flex;gap:6px;padding:12px 16px;border-bottom:1px solid var(--border);background:#0d1526}
  .cd{width:10px;height:10px;border-radius:50%;background:#334155}
  pre{padding:18px 20px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.85rem;color:#cbd5e1;overflow-x:auto}
  .steps{padding:44px 0;display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:16px}
  .step{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:20px}
  .step-num{width:28px;height:28px;border-radius:8px;background:rgba(99,102,241,.18);color:#a5b4fc;display:flex;align-items:center;justify-content:center;font-weight:700;margin-bottom:10px}
  .step h3{font-size:.98rem;margin-bottom:6px}
  .step p{font-size:.88rem;color:var(--muted)}
  .features{padding:30px 0 50px;display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:18px}
  .feat{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:22px}
  .feat h3{font-size:1rem;margin-bottom:8px}
  .feat p{font-size:.9rem;color:var(--muted)}
  .pricing{padding:20px 0 64px}
  .pricing-head{text-align:center;margin-bottom:30px}
  .pricing-head h2{font-size:2rem;margin-bottom:8px}
  .pricing-head p{color:var(--muted)}
  .price-card{max-width:500px;margin:0 auto;background:linear-gradient(180deg,#111b33,#0b1222);border:1px solid #334155;border-radius:20px;padding:34px;box-shadow:0 20px 60px rgba(0,0,0,.45)}
  .price-tag{font-size:2.8rem;font-weight:800;letter-spacing:-.03em}
  .price-tag small{font-size:1rem;font-weight:500;color:var(--muted)}
  .price-list{list-style:none;margin:22px 0}
  .price-list li{display:flex;gap:10px;align-items:center;padding:7px 0;color:#cbd5e1;font-size:.94rem}
  .check{color:var(--success);font-weight:700}
  .pay-btn{width:100%;padding:15px;font-size:1rem;border-radius:12px;border:none;cursor:pointer;font-weight:700;background:linear-gradient(135deg,#6366f1,#06b6d4);color:#fff;display:block;text-align:center;text-decoration:none}
  .secure{text-align:center;font-size:.8rem;color:var(--muted);margin-top:12px}
  .docs{padding:20px 0 60px}
  .docs h2{text-align:center;margin-bottom:8px}
  .docs-sub{text-align:center;color:var(--muted);margin-bottom:26px}
  .endpoint{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:16px 18px;margin-bottom:10px}
  .endpoint code{color:#22d3ee;font-weight:700}
  .endpoint p{color:var(--muted);font-size:.9rem;margin-top:4px}
  .faq{padding:20px 0 70px;max-width:760px;margin:0 auto}
  .faq h2{text-align:center;margin-bottom:22px}
  details{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:15px 18px;margin-bottom:10px}
  summary{cursor:pointer;font-weight:600}
  details p{margin-top:8px;color:var(--muted);font-size:.92rem}
  footer{border-top:1px solid var(--border);padding:24px 0;text-align:center;color:var(--muted);font-size:.85rem}
</style>
</head>
<body>
<div class="glow"></div>
<div class="wrap">
  <nav>
    <div class="brand"><span class="dot"></span> API Toolkit Payante</div>
    <div class="nav-links">
      <a href="#fonctionnement">Fonctionnement</a>
      <a href="#pricing">Tarif</a>
      <a href="#docs">Documentation</a>
      <a href="#faq">FAQ</a>
    </div>
  </nav>

  <section class="hero">
    <div class="badge">⚡ Clé API sk_... générée automatiquement après paiement</div>
    <h1>Des outils développeur puissants<br><span>via une API simple et rapide</span></h1>
    <p class="sub">Générateur de mots de passe, hachage SHA-256, analyse de texte, météo, citations, géolocalisation IP et compteur de quota intégré. Paiement sécurisé Stripe et clé affichée immédiatement.</p>
    <div class="cta-row">
      <a href="{{PAYMENT_LINK}}" target="_blank" rel="noopener" class="btn btn-primary">Payer 10 € / mois et obtenir ma clé</a>
      <a href="#docs" class="btn btn-ghost">Voir la documentation</a>
    </div>

    <div class="codebox">
      <div class="codehead"><span class="cd"></span><span class="cd"></span><span class="cd"></span></div>
      <pre>curl -H "Authorization: Bearer sk_VOTRE_CLE" \
     {{PUBLIC_URL}}/api

# Réponse :
{"status":"ok","message":"Bienvenue sur l'API payante !","usage":"1","quota":5000}</pre>
    </div>
  </section>

  <section class="steps" id="fonctionnement">
    <div class="step">
      <div class="step-num">1</div>
      <h3>Paiement sécurisé Stripe</h3>
      <p>Cliquez sur le bouton de paiement. Vous êtes redirigé vers Stripe Checkout (10 € / mois).</p>
    </div>
    <div class="step">
      <div class="step-num">2</div>
      <h3>Génération automatique</h3>
      <p>Dès la confirmation Stripe, votre clé API unique au format <code>sk_...</code> est créée et stockée de façon sécurisée.</p>
    </div>
    <div class="step">
      <div class="step-num">3</div>
      <h3>Utilisation immédiate</h3>
      <p>Votre clé s’affiche sur la page <code>/merci</code>. Copiez-la et utilisez-la dans l’en-tête <code>Authorization: Bearer sk_...</code>.</p>
    </div>
  </section>

  <section class="pricing" id="pricing">
    <div class="pricing-head">
      <h2>Un tarif simple et transparent</h2>
      <p>5 000 appels par mois inclus. Sans engagement caché.</p>
    </div>
    <div class="price-card">
      <div style="font-size:.85rem;color:#818cf8;font-weight:700;letter-spacing:.08em;text-transform:uppercase;margin-bottom:8px">Offre API Pro</div>
      <div class="price-tag">10 € <small>/ mois</small></div>
      <ul class="price-list">
        <li><span class="check">✓</span> 5 000 requêtes API par mois</li>
        <li><span class="check">✓</span> Clé API <code>sk_...</code> générée instantanément</li>
        <li><span class="check">✓</span> Accès à tous les endpoints <code>/api/*</code></li>
        <li><span class="check">✓</span> Paiement sécurisé par Stripe</li>
        <li><span class="check">✓</span> Suivi du quota via en-têtes <code>X-Usage</code> / <code>X-Quota</code></li>
      </ul>
      <a href="{{PAYMENT_LINK}}" target="_blank" rel="noopener" class="pay-btn">Payer maintenant sur Stripe</a>
      <div class="secure">🔒 Paiement chiffré et sécurisé via Stripe</div>
    </div>
  </section>

  <section class="features">
    <div class="feat"><h3>🔐 Mots de passe robustes</h3><p>Générez des mots de passe aléatoires cryptographiquement sûrs (6 à 64 caractères).</p></div>
    <div class="feat"><h3>🧮 Hachage SHA-256</h3><p>Hachez instantanément n’importe quel texte en SHA-256.</p></div>
    <div class="feat"><h3>📊 Analyse de texte</h3><p>Nombre de mots, caractères et temps de lecture estimé.</p></div>
    <div class="feat"><h3>🌦️ Météo & citations</h3><p>Météo en direct par ville et citation aléatoire à chaque appel.</p></div>
  </section>

  <section class="docs" id="docs">
    <h2>Documentation de l’API</h2>
    <p class="docs-sub">Toutes les routes nécessitent l’en-tête <code>Authorization: Bearer sk_VOTRE_CLE</code>.</p>
    <div class="endpoint"><code>GET /api</code><p>Statut du service, compteur d’utilisation et quota mensuel.</p></div>
    <div class="endpoint"><code>GET /api/password?length=16</code><p>Génère un mot de passe sécurisé (entre 6 et 64 caractères).</p></div>
    <div class="endpoint"><code>GET /api/hash?text=hello</code><p>Retourne le hash SHA-256 du texte fourni.</p></div>
    <div class="endpoint"><code>GET /api/analyze?text=bonjour</code><p>Analyse le nombre de mots, caractères et temps de lecture.</p></div>
    <div class="endpoint"><code>GET /api/ip</code><p>Retourne votre adresse IP, user-agent et méthode HTTP.</p></div>
    <div class="endpoint"><code>GET /api/weather?city=Paris</code><p>Retourne la météo actuelle de la ville demandée.</p></div>
    <div class="endpoint"><code>GET /api/quote</code><p>Retourne une citation aléatoire.</p></div>
  </section>

  <section class="faq" id="faq">
    <h2>Questions fréquentes</h2>
    <details><summary>Quand vais-je recevoir ma clé API ?</summary><p>Immédiatement après le paiement. Stripe vous redirige vers la page <code>/merci</code> qui affiche votre clé <code>sk_...</code>. Notez-la bien, elle n’est affichée qu’une seule fois.</p></details>
    <details><summary>Que se passe-t-il si je dépasse le quota ?</summary><p>Au-delà de 5 000 appels mensuels, l’API répond avec le code HTTP 429.</p></details>
    <details><summary>Comment appeler l’API ?</summary><p>Ajoutez l’en-tête <code>Authorization: Bearer sk_VOTRE_CLE</code> ou le paramètre <code>?key=sk_VOTRE_CLE</code> à vos requêtes.</p></details>
  </section>
</div>
<footer>© 2026 API Toolkit Payante — Propulsé par Go, Stripe & Upstash Redis</footer>
</body>
</html>`

const merciTemplate = `<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Merci — Votre clé API</title>
<style>
  body{margin:0;font-family:Inter,system-ui,sans-serif;background:#070b14;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:24px}
  .card{max-width:680px;width:100%;background:#0f172a;border:1px solid #1e293b;border-radius:18px;padding:34px;text-align:center;box-shadow:0 20px 60px rgba(0,0,0,.45)}
  h1{margin:0 0 10px;font-size:1.8rem}
  p{color:#94a3b8;font-size:.95rem}
  pre{text-align:left;background:#070d1b;border:1px solid #334155;border-radius:12px;padding:16px;color:#facc15;font-size:1rem;word-break:break-all;overflow-x:auto;margin:16px 0}
  code{background:#1e293b;padding:2px 6px;border-radius:4px;color:#facc15}
  .btn{display:inline-block;padding:12px 20px;border-radius:10px;border:none;cursor:pointer;font-weight:700;background:linear-gradient(135deg,#6366f1,#06b6d4);color:#fff;text-decoration:none}
  .btn-copy{width:100%;background:#1e293b;color:#e2e8f0}
  .btn-copy:hover{background:#334155}
  .warn{font-size:.85rem;color:#fbbf24;margin-top:10px}
  .example{text-align:left;background:#070d1b;border:1px solid #1e293b;border-radius:12px;padding:14px;font-size:.82rem;overflow-x:auto;color:#cbd5e1}
</style>
</head>
<body>
<div class="card">
  <h1>✅ Merci pour votre paiement !</h1>
  <p>Votre abonnement est confirmé.</p>
  <div class="warn">⚠️ Notez bien cette clé : elle ne sera plus affichée après expiration de cette page.</div>
  <p style="margin-top:16px;font-weight:600;color:#e2e8f0">Votre clé API :</p>
  <pre id="apiKey">{{API_KEY}}</pre>
  <button class="btn btn-copy" id="copyBtn" type="button">Copier la clé</button>
  <p style="margin-top:18px;text-align:left;font-weight:600;color:#e2e8f0">Exemple d’appel :</p>
  <div class="example">curl -H "Authorization: Bearer {{API_KEY}}" {{PUBLIC_URL}}/api</div>
  <p style="margin-top:24px"><a class="btn" href="/">Retour à l’accueil</a></p>
</div>
<script>
const btn = document.getElementById('copyBtn');
const keyEl = document.getElementById('apiKey');
btn.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(keyEl.textContent.trim());
    btn.textContent = '✅ Clé copiée !';
    setTimeout(() => btn.textContent = 'Copier la clé', 2000);
  } catch(e) {
    btn.textContent = 'Sélectionnez et copiez manuellement';
  }
});
</script>
</body>
</html>`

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
		page := strings.ReplaceAll(landingTemplate, "{{PAYMENT_LINK}}", paymentLink)
		page = strings.ReplaceAll(page, "{{PUBLIC_URL}}", publicURL)
		w.Write([]byte(page))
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
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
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
				http.Error(w, "storage error", http.StatusInternalServerError)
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
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")

		if !rateLimit(clientIP(r), 30, time.Minute) {
			http.Error(w, "trop de requêtes, réessayez", http.StatusTooManyRequests)
			return
		}

		sessionID := r.URL.Query().Get("session_id")
		if sessionID == "" {
			http.Error(w, "session_id manquant", http.StatusBadRequest)
			return
		}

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
		_, _ = redisCmd("DEL", "sess:"+sessionID)

		page := strings.ReplaceAll(merciTemplate, "{{API_KEY}}", key)
		page = strings.ReplaceAll(page, "{{PUBLIC_URL}}", publicURL)
		w.Write([]byte(page))
	})

	server := &http.Server{
		Addr:              "0.0.0.0:" + port,
		Handler:           recoverMiddleware(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	log.Printf("Serveur lancé sur le port %s (publicURL=%s)", port, publicURL)
	if err := server.ListenAndServe(); err != nil {
		log.Fatalf("Erreur serveur: %v", err)
	}
}
