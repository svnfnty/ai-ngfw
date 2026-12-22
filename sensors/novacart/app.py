"""NovaCart — Demo E-Commerce Application with Modern UI."""

from __future__ import annotations

import html
import ipaddress
import json
import os
import random
import time
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

CONTROL_PLANE_URL = os.environ.get("CONTROL_PLANE_URL", "http://control-plane-api:8080").rstrip("/")
GATEWAY_TOKEN = os.environ.get("GATEWAY_TOKEN", "")

DEMO_PRODUCTS = [
    {"sku": "FW-100", "name": "Edge NGFW Appliance", "zone": "Perimeter", "price": 12999, "stock": 12, "desc": "High-throughput layer-7 inspection, 40 Gbps, redundant PSU"},
    {"sku": "SEN-204", "name": "Suricata Deep Packet Probe", "zone": "DMZ", "price": 4999, "stock": 28, "desc": "Multi-gigabit IDS/IPS, Eve JSON, Lua scripting"},
    {"sku": "MON-310", "name": "Zero-Trust Telemetry Collector", "zone": "Core", "price": 7999, "stock": 15, "desc": "eBPF flow export, mutual TLS, policy-aware sampling"},
    {"sku": "ANA-401", "name": "ML Anomaly Engine", "zone": "Cloud", "price": 15999, "stock": 7, "desc": "Isolation Forest + Random Forest ensemble, model registry"},
    {"sku": "POL-502", "name": "Policy Signing Appliance", "zone": "Management", "price": 8999, "stock": 9, "desc": "SHA-256 + Ed25519 signing, rollback, dry-run nftables"},
]

app = FastAPI(
    title="NovaCart — AI-NGFW Demo Store",
    version="1.0.0",
    openapi_url=None,
    docs_url=None,
    redoc_url=None,
)


TRUSTED_PROXY_HOSTS = frozenset(
    host.strip()
    for host in os.environ.get("AI_NGFW_TRUSTED_PROXY_HOSTS", "").split(",")
    if host.strip()
)


def _client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "127.0.0.1"
    forwarded = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    candidate = forwarded if peer in TRUSTED_PROXY_HOSTS and forwarded else peer
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return peer


@app.get("/health")
def health() -> JSONResponse:
    return JSONResponse({"status": "ok", "service": "novacart"})


@app.get("/", response_class=HTMLResponse)
def index(request: Request) -> HTMLResponse:
    ip = _client_ip(request)
    products_html = "".join(
        f"""
        <article class="product" data-sku="{html.escape(p['sku'])}">
          <div class="product-badge">{html.escape(p['zone'])}</div>
          <h3>{html.escape(p['name'])}</h3>
          <p class="desc">{html.escape(p['desc'])}</p>
          <div class="meta">
            <span class="sku">SKU: {html.escape(p['sku'])}</span>
            <span class="stock {'low' if p['stock'] < 10 else ''}">{p['stock']} in stock</span>
          </div>
          <div class="price-row">
            <span class="price">${p['price']:,}</span>
            <button class="btn-add" data-sku="{html.escape(p['sku'])}" data-name="{html.escape(p['name'])}" data-price="{p['price']}">Add to Cart</button>
          </div>
        </article>
        """
        for p in DEMO_PRODUCTS
    )
    # Use a regular string for the HTML template to avoid f-string issues with JS braces
    return HTMLResponse("""
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="UTF-8">
      <meta name="viewport" content="width=device-width, initial-scale=1.0">
      <title>NovaCart — AI-NGFW Protected Demo Store</title>
      <link rel="preconnect" href="https://fonts.googleapis.com">
      <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
      <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
      <style>
        :root {{
          --bg: #f8fafc; --card: #ffffff; --text: #1e293b; --muted: #64748b;
          --primary: #1e3a8a; --primary-hover: #1e40a0; --accent: #0ea5e9;
          --border: #e2e8f0; --success: #16a34a; --warn: #f59e0b; --danger: #dc2626;
          --shadow: 0 1px 3px rgba(0,0,0,0.08), 0 1px 2px rgba(0,0,0,0.06);
          --shadow-lg: 0 10px 25px rgba(0,0,0,0.12);
          --radius: 12px; --radius-sm: 8px;
        }}
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{ font-family: 'Inter', system-ui, sans-serif; background: var(--bg); color: var(--text); line-height: 1.6; min-height: 100vh; }}
        .header {{ background: var(--card); border-bottom: 1px solid var(--border); padding: 1rem 2rem; position: sticky; top: 0; z-index: 100; }}
        .header-inner {{ max-width: 1200px; margin: 0 auto; display: flex; align-items: center; justify-content: space-between; gap: 1rem; }}
        .logo {{ font-weight: 700; font-size: 1.5rem; color: var(--primary); letter-spacing: -0.02em; }}
        .badge-waf {{ background: linear-gradient(135deg, #dbeafe 0%, #bfdbfe 100%); color: var(--primary); padding: 0.35rem 0.85rem; border-radius: 999px; font-size: 0.75rem; font-weight: 600; display: flex; align-items: center; gap: 0.35rem; }}
        .badge-waf::before {{ content: ""; width: 7px; height: 7px; background: var(--primary); border-radius: 50%; animation: pulse 2s infinite; }}
        @keyframes pulse {{ 0%, 100% {{ opacity: 1; }} 50% {{ opacity: 0.5; }} }}
        main {{ max-width: 1200px; margin: 0 auto; padding: 2rem; }}
        .hero {{ text-align: center; margin-bottom: 3rem; }}
        .hero h1 {{ font-size: 2.5rem; font-weight: 700; color: var(--text); margin-bottom: 0.5rem; letter-spacing: -0.03em; }}
        .hero p {{ color: var(--muted); font-size: 1.1rem; max-width: 600px; margin: 0 auto; }}
        .grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 1.5rem; }}
        .product {{ background: var(--card); border: 1px solid var(--border); border-radius: var(--radius); padding: 1.5rem; display: flex; flex-direction: column; transition: transform 0.2s, box-shadow 0.2s; position: relative; }}
        .product:hover {{ transform: translateY(-4px); box-shadow: var(--shadow-lg); }}
        .product-badge {{ background: var(--bg); color: var(--muted); font-size: 0.7rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; padding: 0.25rem 0.6rem; border-radius: var(--radius-sm); display: inline-block; margin-bottom: 0.75rem; width: fit-content; }}
        .product h3 {{ font-size: 1.1rem; font-weight: 600; margin-bottom: 0.5rem; }}
        .product .desc {{ color: var(--muted); font-size: 0.85rem; margin-bottom: 1rem; flex: 1; }}
        .meta {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 1rem; font-size: 0.8rem; }}
        .sku {{ color: var(--muted); font-family: monospace; }}
        .stock {{ font-weight: 500; }}
        .stock.low {{ color: var(--warn); }}
        .price-row {{ display: flex; justify-content: space-between; align-items: center; padding-top: 1rem; border-top: 1px solid var(--border); }}
        .price {{ font-size: 1.35rem; font-weight: 700; color: var(--text); }}
        .btn-add {{ background: var(--primary); color: white; border: none; padding: 0.65rem 1.25rem; border-radius: var(--radius-sm); font-weight: 600; font-size: 0.9rem; cursor: pointer; transition: background 0.15s, transform 0.1s; }}
        .btn-add:hover {{ background: var(--primary-hover); }}
        .btn-add:active {{ transform: scale(0.98); }}
        .cart-drawer {{ position: fixed; top: 0; right: -420px; width: 420px; max-width: 100vw; height: 100vh; background: var(--card); border-left: 1px solid var(--border); box-shadow: var(--shadow-lg); z-index: 200; transition: right 0.3s ease; display: flex; flex-direction: column; }}
        .cart-drawer.open {{ right: 0; }}
        .cart-header {{ padding: 1.25rem; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; }}
        .cart-title {{ font-weight: 600; font-size: 1.1rem; }}
        .cart-close {{ background: none; border: none; font-size: 1.5rem; color: var(--muted); cursor: pointer; line-height: 1; }}
        .cart-items {{ flex: 1; overflow-y: auto; padding: 1rem; }}
        .cart-item {{ display: flex; justify-content: space-between; gap: 1rem; padding: 0.75rem 0; border-bottom: 1px solid var(--border); }}
        .cart-item-info {{ flex: 1; min-width: 0; }}
        .cart-item-name {{ font-weight: 500; font-size: 0.9rem; }}
        .cart-item-price {{ color: var(--muted); font-size: 0.85rem; }}
        .cart-item-qty {{ display: flex; align-items: center; gap: 0.5rem; }}
        .qty-btn {{ width: 28px; height: 28px; border: 1px solid var(--border); background: var(--card); border-radius: 6px; cursor: pointer; display: flex; align-items: center; justify-content: center; font-size: 1rem; }}
        .qty-btn:hover {{ background: var(--bg); }}
        .qty-val {{ font-weight: 600; min-width: 1.5rem; text-align: center; }}
        .cart-footer {{ padding: 1.25rem; border-top: 1px solid var(--border); background: var(--bg); }}
        .cart-total {{ display: flex; justify-content: space-between; font-size: 1.1rem; font-weight: 700; margin-bottom: 1rem; }}
        .btn-checkout {{ width: 100%; background: var(--success); color: white; border: none; padding: 0.85rem; border-radius: var(--radius-sm); font-weight: 600; font-size: 1rem; cursor: pointer; }}
        .cart-overlay {{ position: fixed; inset: 0; background: rgba(15,23,42,0.4); z-index: 150; opacity: 0; visibility: hidden; transition: opacity 0.3s, visibility 0.3s; }}
        .cart-overlay.open {{ opacity: 1; visibility: visible; }}
        .toast {{ position: fixed; bottom: 2rem; left: 50%; transform: translateX(-50%) translateY(100px); background: var(--text); color: white; padding: 1rem 1.5rem; border-radius: var(--radius); box-shadow: var(--shadow-lg); z-index: 300; opacity: 0; transition: all 0.3s; }}
        .toast.show {{ transform: translateX(-50%) translateY(0); opacity: 1; }}
        .empty-cart {{ text-align: center; color: var(--muted); padding: 3rem 1rem; }}
        .empty-cart svg {{ width: 64px; height: 64px; margin-bottom: 1rem; opacity: 0.5; }}
        .footer {{ text-align: center; padding: 2rem; color: var(--muted); font-size: 0.85rem; border-top: 1px solid var(--border); margin-top: 3rem; }}
        .footer code {{ background: var(--bg); padding: 0.15rem 0.4rem; border-radius: 4px; font-size: 0.8rem; }}
        @media (max-width: 640px) {{
          .cart-drawer {{ width: 100%; right: -100%; }}
          .header {{ padding: 1rem; }}
          main {{ padding: 1rem; }}
        }}
      </style>
    </head>
    <body>
      <header class="header">
        <div class="header-inner">
          <div class="logo">NovaCart</div>
          <div class="badge-waf">Protected by AI-NGFW</div>
        </div>
      </header>
      <main>
        <section class="hero">
          <h1>Security Hardware &amp; Software</h1>
          <p>Enterprise-grade firewall appliances, telemetry probes, and ML engines. Every request inspected by the AI-NGFW reverse-proxy WAF.</p>
        </section>
        <div class="grid" id="product-grid">{products_html}</div>
      </main>
      <footer class="footer">
        Client IP seen by app: <code id="client-ip">{ip}</code> (via WAF <code>X-Forwarded-For</code>)<br>
        <a href="/api/products">JSON API</a> · <a href="/health">Health</a>
      </footer>

      <!-- Cart Drawer -->
      <div class="cart-overlay" id="cart-overlay"></div>
      <aside class="cart-drawer" id="cart-drawer" aria-label="Shopping cart">
        <div class="cart-header">
          <span class="cart-title">Cart (<span id="cart-count">0</span>)</span>
          <button class="cart-close" id="cart-close" aria-label="Close cart">&times;</button>
        </div>
        <div class="cart-items" id="cart-items">
          <div class="empty-cart" id="empty-cart">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M6 2L3 6v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V6l-3-4z"/><line x1="3" y1="6" x2="21" y2="6"/><path d="M16 10a4 4 0 0 1-8 0"/></svg>
            <p>Your cart is empty</p>
          </div>
        </div>
        <div class="cart-footer" id="cart-footer" style="display: none;">
          <div class="cart-total">
            <span>Total</span>
            <span id="cart-total">$0</span>
          </div>
          <button class="btn-checkout" id="btn-checkout">Checkout (Demo)</button>
        </div>
      </aside>
      <div class="toast" id="toast" role="status" aria-live="polite"></div>

      <script>
        const cart = new Map(); // sku -> {{name, price, qty}}
        const $ = (sel) => document.querySelector(sel);
        const $$ = (sel) => document.querySelectorAll(sel);

        function formatMoney(n) {{ return '$' + n.toLocaleString(); }}
        function showToast(msg) {{
          const t = $('#toast'); t.textContent = msg; t.classList.add('show');
          setTimeout(() => t.classList.remove('show'), 2500);
        }}
        function htmlEscape(str) {{
          return String(str).replace(/[&<>"']/g, s => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[s]));
        }}
        function updateCartUI() {{
          const count = Array.from(cart.values()).reduce((s, i) => s + i.qty, 0);
          $('#cart-count').textContent = count;
          const itemsEl = $('#cart-items');
          if (count === 0) {{
            itemsEl.innerHTML = '<div class="empty-cart"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M6 2L3 6v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V6l-3-4z"/><line x1="3" y1="6" x2="21" y2="6"/><path d="M16 10a4 4 0 0 1-8 0"/></svg><p>Your cart is empty</p></div>';
            $('#cart-footer').style.display = 'none';
            return;
          }}
          let html = '', total = 0;
          cart.forEach((item, sku) => {{
            const line = item.price * item.qty;
            total += line;
            html += `<div class="cart-item"><div class="cart-item-info"><div class="cart-item-name">${{htmlEscape(item.name)}}</div><div class="cart-item-price">${{formatMoney(item.price)}} each</div></div><div class="cart-item-qty"><button class="qty-btn" data-sku="${{htmlEscape(sku)}}" data-delta="-1">−</button><span class="qty-val">${{item.qty}}</span><button class="qty-btn" data-sku="${{htmlEscape(sku)}}" data-delta="1">+</button></div></div>`;
          }});
          itemsEl.innerHTML = html;
          $('#cart-total').textContent = formatMoney(total);
          $('#cart-footer').style.display = 'block';
        }}
        function openCart() {{ $('#cart-drawer').classList.add('open'); $('#cart-overlay').classList.add('open'); }}
        function closeCart() {{ $('#cart-drawer').classList.remove('open'); $('#cart-overlay').classList.remove('open'); }}

        // Event delegation
        document.addEventListener('click', (e) => {{
          const addBtn = e.target.closest('.btn-add');
          if (addBtn) {{
            const sku = addBtn.dataset.sku, name = addBtn.dataset.name, price = parseInt(addBtn.dataset.price);
            const existing = cart.get(sku);
            if (existing) existing.qty++; else cart.set(sku, {{name, price, qty: 1}});
            updateCartUI(); openCart(); showToast(`Added ${{name}} to cart`);
            return;
          }}
          const qtyBtn = e.target.closest('.qty-btn');
          if (qtyBtn) {{
            const sku = qtyBtn.dataset.sku, delta = parseInt(qtyBtn.dataset.delta);
            const item = cart.get(sku);
            if (!item) return;
            item.qty += delta;
            if (item.qty <= 0) cart.delete(sku);
            updateCartUI();
            return;
          }}
          if (e.target.id === 'cart-close' || e.target.id === 'cart-overlay') {{ closeCart(); return; }}
          if (e.target.id === 'btn-checkout') {{
            showToast('Demo checkout — no payment processed');
            cart.clear(); updateCartUI(); closeCart();
          }}
        }});

        // Keyboard: Escape closes cart
        document.addEventListener('keydown', (e) => {{ if (e.key === 'Escape') closeCart(); }});

        updateCartUI();
      </script>
    </body>
    </html>
    """.format(products_html=products_html, ip=html.escape(ip)))


@app.get("/api/products")
def api_products(request: Request) -> JSONResponse:
    return JSONResponse({"products": DEMO_PRODUCTS, "client_ip": _client_ip(request)})


@app.post("/cart/add")
async def cart_add(request: Request) -> HTMLResponse:
    form = await request.form()
    sku = form.get("sku", "")
    product = next((p for p in DEMO_PRODUCTS if p["sku"] == sku), None)
    if not product:
        return HTMLResponse("<p>Invalid product</p>", status_code=400)
    return HTMLResponse(f"""
    <!DOCTYPE html>
    <html>
    <head><title>Added to Cart</title></head>
    <body style="font-family: system-ui; max-width: 600px; margin: 3rem auto; padding: 0 1rem;">
      <h1>Added to Cart</h1>
      <p><strong>{html.escape(product['name'])}</strong> (SKU: {html.escape(product['sku'])}) — ${product['price']:,}</p>
      <p><a href="/">← Back to Store</a> | <a href="/cart">View Cart</a></p>
    </body>
    </html>
    """)


@app.get("/cart")
def cart() -> HTMLResponse:
    return HTMLResponse("""
    <!DOCTYPE html>
    <html>
    <head><title>Cart</title></head>
    <body style="font-family: system-ui; max-width: 600px; margin: 3rem auto; padding: 0 1rem;">
      <h1>Your Cart</h1>
      <p>(Demo — cart not persisted)</p>
      <p><a href="/">← Back to Store</a></p>
    </body>
    </html>
    """)


@app.get("/search")
def search(request: Request, q: str = "") -> JSONResponse:
    results = [p for p in DEMO_PRODUCTS if q.lower() in p["name"].lower() or q.lower() in p["sku"].lower() or q.lower() in p["desc"].lower()]
    return JSONResponse({"query": q, "results": results, "client_ip": _client_ip(request)})


@app.get("/admin/{path:path}")
def admin_panel(path: str) -> JSONResponse:
    return JSONResponse({"message": f"Admin panel: /{path}", "note": "Protected by WAF path traversal rules"})


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8080)
