# demo-app

A small web app for the lab. Every page shows:

- **which environment, version and pod** served the request, so you can see QA vs prod, which image is running, and load balancing across pods
- **who is logged in**, from the identity headers the ALB adds after a Cognito login (Phase 7)

Before Cognito is set up (Phase 6), it simply shows "Not signed in".

## Endpoints

| Path | What it does |
|---|---|
| `/` | Environment, version, pod, the logged-in user and their verified claims, and some request headers |
| `/api/me` | The same information as JSON |
| `/admin` | `200` for members of the `admins` group, `403` for other signed-in users, `401` if not signed in |
| `/logout` | Expires the ALB session cookie, then sends you to Cognito's logout, then to `/logged-out` |
| `/logged-out` | Landing page after logout. **The ALB must not require login on this path**, or users get sent straight back to the login page. |
| `/healthz` | `{"status":"ok"}`, for Kubernetes probes and the ALB health check |

## Configuration (environment variables)

| Variable | Default | Needed from | Purpose |
|---|---|---|---|
| `APP_ENV` | `local` | Phase 6 | `qa` / `prod`, shown as a coloured badge |
| `APP_VERSION` | `dev` | Phase 6 | Baked in at build time with `--build-arg APP_VERSION=<git sha>` |
| `POD_NAME` | container hostname | optional | Pod name to display (the hostname already *is* the pod name in Kubernetes) |
| `AWS_REGION` | `us-east-1` | Phase 7 | Region of the ALB and the user pool |
| `TRUSTED_ALB_ARNS` | *(empty)* | Phase 7 | Comma-separated ALB ARN(s) whose signatures are trusted (see below) |
| `COGNITO_USER_POOL_ID` | *(empty)* | Phase 7 | Needed to verify the access token and read groups |
| `COGNITO_CLIENT_ID` | *(empty)* | Phase 7 | The app client the ALB uses |
| `COGNITO_DOMAIN` | *(empty)* | Phase 7 | Managed login domain, e.g. `myapp-qa.auth.us-east-1.amazoncognito.com`. Used by `/logout`. |
| `ADMIN_GROUP` | `admins` | optional | Cognito group that can open `/admin` |
| `SESSION_COOKIE_NAME` | `AWSELBAuthSessionCookie` | optional | Change it only if you changed the cookie name on the ALB |
| `LOGOUT_REDIRECT_URL` | `https://<host>/logged-out` | optional | Must be listed in the app client's **allowed sign-out URLs** |
| `DEV_FAKE_USER`, `DEV_FAKE_GROUPS` | *(empty)* | local only | Pretend someone is logged in. Refuses to start unless `APP_ENV=local`. |

None of these are secrets. The app never needs the Cognito client secret, because the ALB does the login.

## Run it locally

With Docker:

```sh
docker build -t demo-app --build-arg APP_VERSION=$(git rev-parse --short HEAD) .
docker run --rm -p 8080:8080 demo-app                            # anonymous
docker run --rm -p 8080:8080 -e DEV_FAKE_USER=me@example.com \
  -e DEV_FAKE_GROUPS=admins demo-app                             # pretend to be an admin
```

Without Docker:

```sh
uv venv && uv pip install -r requirements-dev.txt
.venv/bin/python -m pytest
.venv/bin/uvicorn --factory demo_app.main:create_app --reload --port 8080
```

Open <http://localhost:8080>.

## Facts for your Kubernetes manifests

- Listens on port **8080**
- **Probes:** `GET /healthz`
- Runs as **non-root, UID 10001**, so `runAsNonRoot: true` works
- Stateless: run as many replicas as you like
- Shuts down cleanly on `SIGTERM`

## How login verification works

After Cognito login, the ALB adds these headers to every request it forwards:

| Header | Contents | Trusted? |
|---|---|---|
| `x-amzn-oidc-data` | User claims (sub, email, username), as a JWT **signed by the ALB** | ✅ After verification |
| `x-amzn-oidc-accesstoken` | Cognito access token, a JWT **signed by Cognito**. The only place `cognito:groups` appears. | ✅ After verification |
| `x-amzn-oidc-identity` | The user's `sub` as plain text | ❌ Never. Unsigned, so anyone can send it. |

Anything that can reach the pod directly, without going through the ALB, can send these headers too. So [`auth.py`](demo_app/auth.py) checks:

1. **The ALB signature.** It fetches the public key for the token's `kid` from `https://public-keys.auth.elb.<region>.amazonaws.com/<kid>` and checks the ES256 signature.
2. **The `signer` is your ALB.** Every ALB in a region signs with the **same** keys. Without this check, anyone could create their own ALB and produce tokens your app would accept. That's what `TRUSTED_ALB_ARNS` is for. The page shows a warning until you set it.
3. **The expiry.** For ALB tokens, `exp` is in the JWT **header**, not the payload, so ordinary JWT libraries don't check it.
4. **The access token:** signed by your user pool (its JWKS), `token_use=access`, issued to your app client.
5. **Both tokens describe the same user** (same `sub`).

If something fails, the page explains why in a yellow box, which helps when debugging your setup.
