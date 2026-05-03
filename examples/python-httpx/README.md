# python-httpx example

`httpx.Client(transport=AttestedTransport())` smoke test for `tresorhq-attest`.

## Run

```bash
# Install the SDK from source (only needed once / after SDK changes):
python -m pip install -e ../../python

python -m pip install -e .
python main.py
```

Or against another host:

```bash
ATTEST_HOST=https://your-private-deployment.example.com python main.py
```

## Expected output

```
→ https://api.trytresor.com/v1/models
← 200 OK
{ "data": [ ... ] }
```

If verification fails the script exits with code `2` and prints the typed
exception class (e.g. `MeasurementNotAllowedError`, `SPKIMismatchError`,
`BundleExpiredError`). No request body is sent and no response body is read in
that case.
