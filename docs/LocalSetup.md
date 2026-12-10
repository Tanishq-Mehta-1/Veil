# Local setup

Veil is an experimental Chromium extension prototype. Use synthetic credentials only. Do not enter real account passwords or store them in this project.

## Requirements

- Java 17
- Docker Engine with the `docker compose` command
- Chromium or another Chromium-based browser

## 1. Create local database settings

From the repository root, copy the example settings file:

```sh
cp .env.example .env
```

Edit `.env` and replace `POSTGRES_PASSWORD` with a value for your local development database. These settings are only for the local PostgreSQL container; they are not a Veil account password or vault passphrase. Keep `.env` on your computer and do not commit it.

`POSTGRES_PORT` is the port on your computer. The example uses `15432` to avoid the common local PostgreSQL port `5432`. If that port is already in use, choose another free port. The application reads the same setting when it connects to PostgreSQL.

## 2. Start PostgreSQL

Run these commands from the repository root:

```sh
docker compose up -d db
docker compose ps
```

Wait until the `db` service reports `healthy` before starting the API. Compose stores database files in a named volume so they persist when the container stops.

## 3. Start the API

Start the API from the `backend` directory. This working directory lets Spring Boot find the root `.env` file through the path configured in `application.properties`.

On Linux or macOS:

```sh
cd backend
./mvnw spring-boot:run
```

On Windows PowerShell:

```powershell
cd backend
.\mvnw.cmd spring-boot:run
```

Flyway applies the versioned SQL migration during startup. To check the API from another terminal, run:

```sh
curl http://localhost:8080/api/health
```

The expected response is:

```json
{"status":"ok"}
```

## 4. Load the extension

1. Open `chrome://extensions` in Chromium.
2. Turn on **Developer mode**.
3. Choose **Load unpacked** and select this repository's `extension` directory.
4. Open the Veil popup. It should show `API Health: ok` while the API is running.

## Stop the local services

Stop the API with `Ctrl+C` in its terminal. From the repository root, stop the database container with:

```sh
docker compose down
```

The named database volume remains so the local data is available the next time you start PostgreSQL.
