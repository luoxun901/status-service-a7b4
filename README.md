# status-service

Small Node.js status service with a WebSocket endpoint. No dependencies.

Run:

```sh
PORT=3000 UUID=<uuid> WS_PATH=/ws npm start
```

- `GET /` returns a status page.
- `GET /health` returns `ok`.
- WebSocket upgrades are accepted on `WS_PATH`.
