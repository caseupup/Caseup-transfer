# CaseUp Transfer

Cloudflare Worker for handling secure CaseUp transfers.

## Deployment

This repository is connected to Cloudflare Workers Builds.

-   Production branch: `main`
-   Build command: leave empty
-   Deploy command: `npx wrangler deploy`

## Required secret

In the Cloudflare Worker settings, add the following secret:

-   `FIREBASE_SERVICE_ACCOUNT`

Keep the Firebase service-account JSON private. Never commit it to this
repository.

## Build test

Cloudflare build test
