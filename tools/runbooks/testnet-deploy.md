# Runbook: testnet-deploy

Register and run constitutional governance nodes on a Bittensor testnet subnet.

> ⚠️ This tool mutates on-chain state and is **not idempotent**. Confirm
> wallet, hotkey, and `--netuid` before every run.

## Prerequisite
```bash
uv run --no-sync python -c "from constitutional_swarm.bittensor.protocol import MinerConfig"
# If this ImportErrors, install the extra:
uv sync --no-sources --extra bittensor
```

## Commands
Paid on-chain actions (`register`, and first-time hotkey registration by `miner` /
`validator`) prompt for a typed `yes`. Pass `--yes` to confirm non-interactively; without
a TTY and without `--yes` the script exits before signing. A hotkey that is already
registered on the netuid is not registered again.

All three subcommands take `--network test` (default) or `--network local` (a localnet on a
loopback address, `ws://127.0.0.1:9944` unless `BT_SUBTENSOR_CHAIN_ENDPOINT` says otherwise).
Mainnet and custom endpoints are rejected. Before signing, the script checks the endpoint the
SDK actually connected to and exits if `local` is not loopback or `test` is not the public
testnet endpoint.

```bash
# Register a hotkey on the subnet
uv run --no-sync python scripts/testnet_deploy.py register \
  --wallet-name <w> --wallet-hotkey <h>

# Run a miner
uv run --no-sync python scripts/testnet_deploy.py miner \
  --wallet-name <w> --wallet-hotkey <h> \
  --constitution examples/constitution.yaml \
  --netuid <n> --port 8091 \
  --capabilities governance-judgment --domains general

# Run a validator
uv run --no-sync python scripts/testnet_deploy.py validator \
  --wallet-name <w> --wallet-hotkey <h> --netuid <n>
```

## Validate
The subnet metagraph should list the registered hotkey after `register`.

## Common failures
| Symptom | Cause | Fix |
|---|---|---|
| `ModuleNotFoundError: bittensor` | extra not installed | `uv sync --no-sources --extra bittensor` |
| chain rejection on register | wrong netuid / low balance | verify netuid, fund wallet |
