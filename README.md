# Model Subscription Proxy

A self-hosted HTTP backend for kagent under an operator-only network boundary. It sends eligible GPT requests to the public OpenAI Responses API using Sign in with ChatGPT and sends embedding requests to a local OpenAI-compatible server. API-key traffic is selected by a separate kagent `ModelConfig` and handled by the gateway.

## Run

Set the service environment and start the binary without arguments.

| Variable | Value |
| --- | --- |
| `PROXY_STATE_FILE` | Path to a credential file on a private, persistent volume |
| `EMBEDDINGS_URL` | Internal HTTP(S) URL ending in `/v1/embeddings` |
| `PROXY_LISTEN` | Optional bind address. Defaults to `:8080` |

The service exposes `GET /healthz`, `POST /v1/responses`, and `POST /v1/embeddings`. Place it behind the authenticated model route and restrict direct network access to that gateway. The health endpoint represents process availability, so local embeddings can be used before GPT sign-in.

## Sign in and transfer a grant

Build the same binary for the Mac running the operator's browser. Create or read the destination host identifier by running `model-subscription-proxy host-id` with the destination's `PROXY_STATE_FILE`. The identifier is public metadata and stays on the destination volume.

Run the following on the Mac. Open the URL printed by the command and approve the ChatGPT plan usage scope.

```sh
go build -o model-subscription-proxy .
./model-subscription-proxy login --state "$HOME/.config/model-subscription-proxy/credentials.json" --host-id "$PROXY_HOST_ID"
```

Through an operator-controlled encrypted channel, pass the file to `model-subscription-proxy import` on the destination as standard input. Keep the Mac file protected so subsequent sign-ins can reuse the issued client registration. The destination refreshes the imported tokens. Use the same Mac state file and destination host identifier to sign in again when the renewable session expires or is revoked.

The grant belongs to this connected, operator-controlled kagent instance, including background jobs the operator explicitly authorizes. Keep credential files out of Git and logs. OpenAI documents the [self-hosted transfer flow](https://developers.openai.com/siwc/token-sharing-open-source/self-hosted-vms) and the [plan usage conditions](https://openai.com/policies/sign-in-with-chatgpt-terms/#3-siwc-scope-specific-terms).

## Build and release

```sh
go test -race ./...
docker build --platform linux/amd64 .
```

CI builds the Linux image for pull requests. A version tag on the source repository publishes the matching tag to GHCR. Release the image before merging the GitOps change that references it.
