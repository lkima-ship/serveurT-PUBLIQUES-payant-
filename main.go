package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/stripe/stripe-go/v78"
	"github.com/stripe/stripe-go/v78/checkout/session"
	"github.com/stripe/stripe-go/v78/webhook"
)

var (
	httpClient       = &http.Client{Timeout: 10 * time.Second}
	upstashURL       string
	upstashToken     string
	baseURL          string
	webhookSecret    string
	stripePriceID    string
	priceAmountCents int64
	currency         string
	checkoutMode     string
	productName      string
	monthlyQuota     int64
)

func initConfig() {
	upstashURL = strings.TrimRight(os.Getenv("UPSTASH_REDIS_REST_URL"), "/")
	upstashToken = os.Getenv("UPSTASH_REDIS_REST_TOKEN")
	baseURL = strings.TrimRight(os.Getenv("BASE_URL"), "/")
	if baseURL == "" {
		baseURL = "http://localhost:8080"
	}
	webhookSecret = os.Getenv("STRIPE_WEBHOOK_SECRET")
	stripePriceID = os.Getenv("STRIPE_PRICE_ID")
	currency = strings.ToLower(os.Getenv("CURRENCY"))
	if currency == "" {
		currency = "eur"
	}
	productName = os.Getenv("PRODUCT_NAME")
	if productName == "" {
		productName = "API Publique Payante — Accès mensuel"
	}
	checkoutMode = os.Getenv("STRIPE_MODE")
	if checkoutMode == "" {
		if stripePriceID != "" {
			checkoutMode = "subscription"
		} else {
			checkoutMode = "subscription"
		}
	}
	amountStr := os.Getenv("PRICE_AMOUNT_CENTS")
	if amountStr == "" {
		priceAmountCents = 999 // 9,99 € par défaut
	} else {
		v, err := strconv.ParseInt(amountStr, 10, 64)
		if err != nil || v <= 0 {
			priceAmountCents = 999
		} else {
			priceAmountCents = v
		}
	}
	quotaStr := os.Getenv("MONTHLY_QUOTA")
	if quotaStr == "" {
		monthlyQuota = 5000
	} else {
		v, err := strconv.ParseInt(quotaStr, 10, 64)
		if err != nil || v <= 0 {
			monthlyQuota = 5000
		} else {
			monthlyQuota = v
		}
	}

	stripe.Key = os.Getenv("STRIPE_SECRET_KEY")
}

// ---------- Upstash Redis REST ----------

func redisCmd(ctx context.Context, args ...interface{}) (interface{}, error) {
	if upstashURL == "" || upstashToken == "" {
		return nil, fmt.Errorf("UPSTASH_REDIS_REST_URL ou UPSTASH_REDIS_REST_TOKEN manquant")
	}
	body, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, upstashURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+upstashToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var out struct {
		Result interface{} `json:"result"`
		Error  string      `json:"error"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("redis response: %s", string(raw))
	}
	if out.Error != "" {
		return nil, fmt.Errorf("redis error: %s", out.Error)
	}
	return out.Result, nil
}

// ---------- Helpers ----------

func hashKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func generateAPIKey() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "sk_api_" + hex.EncodeToString(b), nil
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// ---------- Handlers ----------

func handleHome(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(landingHTML))
}

func handleCheckout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Méthode non autorisée", http.StatusMethodNotAllowed)
		return
	}
	if stripe.Key == "" {
		writeJSON(w, http.StatusInternalServerError, map[string]string{
			"error": "STRIPE_SECRET_KEY manquant",
		})
		return
	}

	var email string
	ct := r.Header.Get("Content-Type")
	if strings.Contains(ct, "application/json") {
		var body struct {
			Email string `json:"email"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		email = strings.TrimSpace(body.Email)
	} else {
		_ = r.ParseForm()
		email = strings.TrimSpace(r.FormValue("email"))
	}

	params := &stripe.CheckoutSessionParams{
		Mode: stripe.String(checkoutMode),
		LineItems: []*stripe.CheckoutSessionLineItemParams{
			{
				Quantity: stripe.Int64(1),
			},
		},
		SuccessURL: stripe.String(baseURL + "/merci?session_id={CHECKOUT_SESSION_ID}"),
		CancelURL:  stripe.String(baseURL + "/?canceled=1"),
	}
	if email != "" {
		params.CustomerEmail = stripe.String(email)
	}

	if stripePriceID != "" {
		params.LineItems[0].Price = stripe.String(stripePriceID)
	} else {
		priceData := &stripe.CheckoutSessionLineItemPriceDataParams{
			Currency:   stripe.String(currency),
			UnitAmount: stripe.Int64(priceAmountCents),
			ProductData: &stripe.CheckoutSessionLineItemPriceDataProductDataParams{
				Name: stripe.String(productName),
			},
		}
		if checkoutMode == "subscription" {
			priceData.Recurring = &stripe.CheckoutSessionLineItemPriceDataRecurringParams{
				Interval: stripe.String("month"),
			}
		}
		params.LineItems[0].PriceData = priceData
	}

	sess, err := session.New(params)
	if err != nil {
		log.Printf("Stripe session error: %v", err)
		writeJSON(w, http.StatusBadGateway, map[string]string{
			"error": "Impossible de créer la session Stripe",
		})
		return
	}

	if strings.Contains(r.Header.Get("Accept"), "application/json") || strings.Contains(ct, "application/json") {
		writeJSON(w, http.StatusOK, map[string]string{"url": sess.URL})
		return
	}
	http.Redirect(w, r, sess.URL, http.StatusSeeOther)
}

func handleWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	payload, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	sig := r.Header.Get("Stripe-Signature")

	var event stripe.Event
	if webhookSecret != "" {
		event, err = webhook.ConstructEvent(payload, sig, webhookSecret)
		if err != nil {
			log.Printf("Webhook signature error: %v", err)
			http.Error(w, "invalid signature", http.StatusBadRequest)
			return
		}
	} else {
		if err := json.Unmarshal(payload, &event); err != nil {
			http.Error(w, "invalid payload", http.StatusBadRequest)
			return
		}
	}

	if event.Type == "checkout.session.completed" {
		var sess stripe.CheckoutSession
		if err := json.Unmarshal(event.Data.Raw, &sess); err != nil {
			log.Printf("Unmarshal session error: %v", err)
			http.Error(w, "unmarshal error", http.StatusBadRequest)
			return
		}

		email := ""
		if sess.CustomerDetails != nil {
			email = sess.CustomerDetails.Email
		}
		if email == "" && sess.CustomerEmail != "" {
			email = sess.CustomerEmail
		}

		apiKey, err := generateAPIKey()
		if err != nil {
			log.Printf("generateAPIKey error: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		keyHash := hashKey(apiKey)

		ctx := r.Context()
		record, _ := json.Marshal(map[string]interface{}{
			"email":      email,
			"created_at": time.Now().UTC().Format(time.RFC3339),
			"plan":       checkoutMode,
			"limit":      monthlyQuota,
			"active":     true,
		})

		// Stocke le hash de la clé (sans expiration)
		if _, err := redisCmd(ctx, "SET", "apikey:"+keyHash, string(record)); err != nil {
			log.Printf("redis SET apikey error: %v", err)
			http.Error(w, "redis error", http.StatusInternalServerError)
			return
		}
		// Stocke temporairement la clé en clair pour la page /merci (30 min)
		if _, err := redisCmd(ctx, "SET", "session:"+sess.ID, apiKey, "EX", 1800); err != nil {
			log.Printf("redis SET session error: %v", err)
		}
		log.Printf("API key générée pour session %s (%s)", sess.ID, email)
	}

	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func handleSessionKey(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/session/")
	id = strings.TrimSpace(id)
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "session_id manquant"})
		return
	}
	val, err := redisCmd(r.Context(), "GET", "session:"+id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "redis error"})
		return
	}
	if val == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"ready": false})
		return
	}
	key, _ := val.(string)
	if key == "" {
		writeJSON(w, http.StatusOK, map[string]interface{}{"ready": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ready":   true,
		"api_key": key,
	})
}

func handleMerci(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(merciHTML))
}

func handleAPIPing(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	key := ""
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		key = strings.TrimSpace(auth[7:])
	}
	if key == "" {
		key = strings.TrimSpace(r.Header.Get("X-API-Key"))
	}
	if key == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Clé API manquante"})
		return
	}

	ctx := r.Context()
	keyHash := hashKey(key)

	raw, err := redisCmd(ctx, "GET", "apikey:"+keyHash)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "redis error"})
		return
	}
	if raw == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Clé API invalide"})
		return
	}

	var meta struct {
		Email  string `json:"email"`
		Plan   string `json:"plan"`
		Limit  int64  `json:"limit"`
		Active bool   `json:"active"`
	}
	_ = json.Unmarshal([]byte(fmt.Sprint(raw)), &meta)
	if !meta.Active {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "Clé API désactivée"})
		return
	}
	limit := meta.Limit
	if limit <= 0 {
		limit = monthlyQuota
	}

	month := time.Now().UTC().Format("2006-01")
	quotaKey := fmt.Sprintf("quota:%s:%s", keyHash, month)
	countRaw, err := redisCmd(ctx, "INCR", quotaKey)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "redis quota error"})
		return
	}
	// TTL 35 jours sur le compteur mensuel
	_, _ = redisCmd(ctx, "EXPIRE", quotaKey, 35*24*3600)

	var used int64
	switch v := countRaw.(type) {
	case float64:
		used = int64(v)
	case string:
		used, _ = strconv.ParseInt(v, 10, 64)
	}

	if used > limit {
		writeJSON(w, http.StatusTooManyRequests, map[string]interface{}{
			"error": "Quota mensuel dépassé",
			"used":  used,
			"limit": limit,
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":        true,
		"email":     meta.Email,
		"plan":      meta.Plan,
		"used":      used,
		"limit":     limit,
		"remaining": limit - used,
		"message":   "API opérationnelle",
	})
}

func main() {
	initConfig()

	mux := http.NewServeMux()
	mux.HandleFunc("/", handleHome)
	mux.HandleFunc("/checkout", handleCheckout)
	mux.HandleFunc("/webhook", handleWebhook)
	mux.HandleFunc("/api/session/", handleSessionKey)
	mux.HandleFunc("/merci", handleMerci)
	mux.HandleFunc("/v1/ping", handleAPIPing)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	log.Printf("Serveur démarré sur :%s (baseURL=%s, mode=%s)", port, baseURL, checkoutMode)
	if err := http.ListenAndServe(":"+port, mux); err != nil {
		log.Fatal(err)
	}
}

// ---------- HTML Pages ----------

const landingHTML = `<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>API Publique Payante — Accès Instantané</title>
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
  .hero{padding:78px 0 56px;text-align:center}
  .badge{display:inline-flex;align-items:center;gap:8px;background:rgba(99,102,241,.12);border:1px solid rgba(99,102,241,.35);color:#c7d2fe;padding:6px 14px;border-radius:999px;font-size:.82rem;margin-bottom:20px}
  h1{font-size:clamp(2rem,5vw,3.3rem);line-height:1.15;letter-spacing:-.02em;margin-bottom:18px}
  h1 span{background:linear-gradient(90deg,#818cf8,#22d3ee);-webkit-background-clip:text;background-clip:text;color:transparent}
  .sub{max-width:640px;margin:0 auto 32px;color:var(--muted);font-size:1.08rem}
  .cta-row{display:flex;justify-content:center;gap:14px;flex-wrap:wrap}
  .btn{display:inline-flex;align-items:center;justify-content:center;padding:14px 26px;border-radius:12px;font-weight:600;font-size:.98rem;border:none;cursor:pointer;text-decoration:none;transition:.2s}
  .btn-primary{background:linear-gradient(135deg,var(--accent),#4f46e5);color:#fff;box-shadow:0 8px 30px rgba(99,102,241,.35)}
  .btn-primary:hover{transform:translateY(-2px);filter:brightness(1.08)}
  .btn-ghost{background:transparent;border:1px solid var(--border);color:var(--text)}
  .btn-ghost:hover{border-color:#475569;background:rgba(255,255,255,.03)}
  .codebox{max-width:720px;margin:46px auto 0;background:#0b1120;border:1px solid var(--border);border-radius:14px;overflow:hidden;text-align:left}
  .codehead{display:flex;gap:6px;padding:12px 16px;border-bottom:1px solid var(--border);background:#0d1526}
  .cd{width:10px;height:10px;border-radius:50%;background:#334155}
  pre{padding:18px 20px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.85rem;color:#cbd5e1;overflow-x:auto}
  .features{padding:56px 0;display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:18px}
  .feat{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:22px}
  .feat h3{font-size:1rem;margin-bottom:8px}
  .feat p{font-size:.9rem;color:var(--muted)}
  .pricing{padding:40px 0 70px}
  .pricing-head{text-align:center;margin-bottom:34px}
  .pricing-head h2{font-size:2rem;margin-bottom:8px}
  .pricing-head p{color:var(--muted)}
  .price-card{max-width:480px;margin:0 auto;background:linear-gradient(180deg,#111b33,#0b1222);border:1px solid #334155;border-radius:20px;padding:34px;box-shadow:0 20px 60px rgba(0,0,0,.45)}
  .price-tag{font-size:2.8rem;font-weight:800;letter-spacing:-.03em}
  .price-tag small{font-size:1rem;font-weight:500;color:var(--muted)}
  .price-list{list-style:none;margin:24px 0}
  .price-list li{display:flex;gap:10px;align-items:center;padding:7px 0;color:#cbd5e1;font-size:.94rem}
  .check{color:var(--success);font-weight:700}
  .pay-form{display:flex;flex-direction:column;gap:12px}
  .pay-form input{padding:13px 14px;border-radius:10px;border:1px solid var(--border);background:#070d1b;color:#fff;font-size:.95rem;outline:none}
  .pay-form input:focus{border-color:var(--accent)}
  .pay-btn{width:100%;padding:15px;font-size:1rem;border-radius:12px;border:none;cursor:pointer;font-weight:700;background:linear-gradient(135deg,#6366f1,#06b6d4);color:#fff}
  .pay-btn:disabled{opacity:.6;cursor:wait}
  .secure{text-align:center;font-size:.8rem;color:var(--muted);margin-top:12px}
  .msg{font-size:.88rem;text-align:center;min-height:20px}
  .msg.err{color:#f87171}
  .faq{padding:30px 0 80px;max-width:760px;margin:0 auto}
  .faq h2{text-align:center;margin-bottom:24px}
  details{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:16px 18px;margin-bottom:10px}
  summary{cursor:pointer;font-weight:600}
  details p{margin-top:10px;color:var(--muted);font-size:.92rem}
  footer{border-top:1px solid var(--border);padding:26px 0;text-align:center;color:var(--muted);font-size:.85rem}
</style>
</head>
<body>
<div class="glow"></div>
<div class="wrap">
  <nav>
    <div class="brand"><span class="dot"></span> API Publique Payante</div>
    <div class="nav-links">
      <a href="#features">Fonctionnalités</a>
      <a href="#pricing">Tarif</a>
      <a href="#faq">FAQ</a>
    </div>
  </nav>

  <section class="hero">
    <div class="badge">⚡ Clé API générée instantanément après paiement</div>
    <h1>Accédez à votre API publique<br><span>en moins de 30 secondes</span></h1>
    <p class="sub">Un abonnement simple, une clé sécurisée (SHA-256), un quota mensuel clair et une infrastructure Redis ultra-rapide. Idéal pour prototypes, bots, dashboards et automatisations.</p>
    <div class="cta-row">
      <a href="#pricing" class="btn btn-primary">Obtenir ma clé API</a>
      <a href="#features" class="btn btn-ghost">Voir les fonctionnalités</a>
    </div>

    <div class="codebox">
      <div class="codehead"><span class="cd"></span><span class="cd"></span><span class="cd"></span></div>
      <pre>curl -H "Authorization: Bearer sk_api_VOTRE_CLE" \
     https://votre-domaine/v1/ping

# Réponse :
{"ok":true,"used":1,"limit":5000,"remaining":4999}</pre>
    </div>
  </section>

  <section class="features" id="features">
    <div class="feat"><h3>🔐 Clés hashées SHA-256</h3><p>Votre clé n’est jamais stockée en clair en base. Seul son hash SHA-256 est conservé dans Redis.</p></div>
    <div class="feat"><h3>📊 Quota mensuel automatique</h3><p>Suivi en temps réel via Upstash Redis avec réinitialisation mensuelle et limite configurable.</p></div>
    <div class="feat"><h3>💳 Paiement Stripe sécurisé</h3><p>Checkout hébergé par Stripe, webhook signé et provisionnement automatique de la clé.</p></div>
    <div class="feat"><h3>⚡ Prêt immédiatement</h3><p>Dès la confirmation du paiement, votre clé s’affiche sur la page de remerciement.</p></div>
  </section>

  <section class="pricing" id="pricing">
    <div class="pricing-head">
      <h2>Un tarif simple et transparent</h2>
      <p>Pas d’engagement caché. Annulable à tout moment depuis Stripe.</p>
    </div>
    <div class="price-card">
      <div style="font-size:.85rem;color:#818cf8;font-weight:700;letter-spacing:.08em;text-transform:uppercase;margin-bottom:8px">Offre API</div>
      <div class="price-tag">9,99 € <small>/ mois</small></div>
      <ul class="price-list">
        <li><span class="check">✓</span> 5 000 requêtes API par mois</li>
        <li><span class="check">✓</span> Clé API générée instantanément</li>
        <li><span class="check">✓</span> Sécurité SHA-256 + Redis Upstash</li>
        <li><span class="check">✓</span> Paiement sécurisé par Stripe</li>
        <li><span class="check">✓</span> Support par email</li>
      </ul>
      <form class="pay-form" id="payForm">
        <input type="email" id="email" name="email" placeholder="Votre email (optionnel)" autocomplete="email">
        <button type="submit" class="pay-btn" id="payBtn">Payer et recevoir ma clé API</button>
      </form>
      <div class="msg" id="msg"></div>
      <div class="secure">🔒 Paiement chiffré et sécurisé via Stripe Checkout</div>
    </div>
  </section>

  <section class="faq" id="faq">
    <h2>Questions fréquentes</h2>
    <details><summary>Quand vais-je recevoir ma clé API ?</summary><p>Immédiatement après la confirmation du paiement Stripe. Vous êtes redirigé vers une page sécurisée qui affiche votre clé.</p></details>
    <details><summary>Que se passe-t-il si je dépasse le quota ?</summary><p>Les requêtes suivantes renvoient une erreur HTTP 429 jusqu’au mois suivant ou à l’augmentation de votre offre.</p></details>
    <details><summary>Puis-je annuler mon abonnement ?</summary><p>Oui, à tout moment depuis le portail client Stripe. L’accès reste actif jusqu’à la fin de la période payée.</p></details>
    <details><summary>Comment utiliser la clé ?</summary><p>Envoyez l’en-tête <code>Authorization: Bearer VOTRE_CLE</code> ou <code>X-API-Key: VOTRE_CLE</code> sur vos requêtes.</p></details>
  </section>
</div>
<footer>© 2026 API Publique Payante — Propulsé par Go, Stripe & Upstash Redis</footer>

<script>
const form = document.getElementById('payForm');
const btn = document.getElementById('payBtn');
const msg = document.getElementById('msg');

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  btn.disabled = true;
  btn.textContent = 'Redirection vers Stripe...';
  msg.textContent = '';
  msg.className = 'msg';
  try {
    const res = await fetch('/checkout', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
      body: JSON.stringify({ email: document.getElementById('email').value.trim() })
    });
    const data = await res.json();
    if (!res.ok || !data.url) {
      throw new Error(data.error || 'Erreur lors de la création du paiement');
    }
    window.location.href = data.url;
  } catch (err) {
    msg.textContent = err.message || 'Erreur inattendue';
    msg.className = 'msg err';
    btn.disabled = false;
    btn.textContent = 'Payer et recevoir ma clé API';
  }
});
</script>
</body>
</html>`

const merciHTML = `<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Merci — Votre clé API</title>
<style>
  body{margin:0;font-family:Inter,system-ui,sans-serif;background:#070b14;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:24px}
  .card{max-width:640px;width:100%;background:#0f172a;border:1px solid #1e293b;border-radius:18px;padding:34px;text-align:center;box-shadow:0 20px 60px rgba(0,0,0,.45)}
  h1{margin:0 0 10px;font-size:1.8rem}
  p{color:#94a3b8;font-size:.95rem}
  .status{margin:20px 0;font-size:.9rem;color:#818cf8}
  .keybox{display:none;text-align:left;background:#070d1b;border:1px solid #334155;border-radius:12px;padding:16px;margin:18px 0}
  .keybox code{display:block;font-family:ui-monospace,monospace;font-size:.85rem;color:#22d3ee;word-break:break-all;margin-bottom:12px}
  .btn{display:inline-block;padding:12px 20px;border-radius:10px;border:none;cursor:pointer;font-weight:700;background:linear-gradient(135deg,#6366f1,#06b6d4);color:#fff;text-decoration:none}
  .btn-copy{width:100%;background:#1e293b;color:#e2e8f0}
  .btn-copy:hover{background:#334155}
  .warn{font-size:.8rem;color:#fbbf24;margin-top:10px}
  pre{text-align:left;background:#070d1b;border:1px solid #1e293b;border-radius:12px;padding:14px;font-size:.8rem;overflow-x:auto;color:#cbd5e1}
</style>
</head>
<body>
<div class="card">
  <h1>🎉 Merci pour votre paiement !</h1>
  <p>Votre abonnement est confirmé. Votre clé API est en cours de génération.</p>
  <div class="status" id="status">Connexion à Stripe et récupération de la clé...</div>

  <div class="keybox" id="keybox">
    <div style="font-size:.8rem;color:#94a3b8;margin-bottom:6px">Votre clé API secrète :</div>
    <code id="apikey"></code>
    <button class="btn btn-copy" id="copyBtn" type="button">Copier la clé</button>
    <div class="warn">⚠️ Conservez cette clé en sécurité. Elle ne sera plus affichée après expiration de cette session (30 min).</div>
  </div>

  <div id="usage" style="display:none">
    <p style="margin-top:18px;text-align:left;font-weight:600">Exemple d’appel :</p>
    <pre id="curlExample"></pre>
  </div>

  <p style="margin-top:24px"><a class="btn" href="/">Retour à l’accueil</a></p>
</div>

<script>
const params = new URLSearchParams(window.location.search);
const sessionId = params.get('session_id');
const statusEl = document.getElementById('status');
const keybox = document.getElementById('keybox');
const apikeyEl = document.getElementById('apikey');
const copyBtn = document.getElementById('copyBtn');
const usageEl = document.getElementById('usage');
const curlEl = document.getElementById('curlExample');

if (!sessionId) {
  statusEl.textContent = 'Session introuvable.';
} else {
  let attempts = 0;
  const maxAttempts = 15;
  const poll = async () => {
    attempts++;
    try {
      const res = await fetch('/api/session/' + encodeURIComponent(sessionId));
      const data = await res.json();
      if (data.ready && data.api_key) {
        statusEl.textContent = '✅ Votre clé API est prête !';
        apikeyEl.textContent = data.api_key;
        keybox.style.display = 'block';
        usageEl.style.display = 'block';
        curlEl.textContent = 'curl -H "Authorization: Bearer ' + data.api_key + '" ' + window.location.origin + '/v1/ping';
        return;
      }
    } catch (e) {}
    if (attempts < maxAttempts) {
      setTimeout(poll, 2000);
    } else {
      statusEl.textContent = 'La clé met plus de temps que prévu. Vérifiez votre email ou réessayez dans une minute.';
    }
  };
  poll();
}

copyBtn.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(apikeyEl.textContent);
    copyBtn.textContent = '✅ Clé copiée !';
    setTimeout(() => copyBtn.textContent = 'Copier la clé', 2000);
  } catch(e) {
    copyBtn.textContent = 'Sélectionnez et copiez manuellement';
  }
});
</script>
</body>
</html>`
