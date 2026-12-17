package com.example.Face.API;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import org.springframework.web.bind.annotation.*;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.HashSet;

@RestController
@RequestMapping("/api/vault")
public class VaultApi {
    private final JdbcClient jdbc;
    private final ObjectMapper json;

    public VaultApi(JdbcClient jdbc, ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    private static long account(BearerTokenAuthentication auth) {
        return (Long) auth.getTokenAttributes().get("account_id");
    }

    private static byte[] binary(JsonNode node, String field, int exact, int max) {
        JsonNode value = node.path(field);
        if (!value.isTextual()) throw new IllegalArgumentException();
        String text = value.textValue();
        if (text.length() > (max * 4 + 2) / 3 || !text.matches("[A-Za-z0-9_-]+")) throw new IllegalArgumentException();
        byte[] bytes = Base64.getUrlDecoder().decode(text);
        if (bytes.length > max || (exact >= 0 && bytes.length != exact)
                || !Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(text)) throw new IllegalArgumentException();
        return bytes;
    }

    private static void wrapper(JsonNode wrap, boolean passphrase) {
        if (!wrap.isObject() || !"xchacha20poly1305".equals(wrap.path("algorithm").asText())) throw new IllegalArgumentException();
        if (passphrase) {
            if (!"argon2id-v19".equals(wrap.path("kdf").asText())
                    || !integerEquals(wrap.path("memoryKiB"), 19456) || !integerEquals(wrap.path("iterations"), 2)
                    || !integerEquals(wrap.path("parallelism"), 1)) throw new IllegalArgumentException();
        } else if (!"hkdf-sha256".equals(wrap.path("kdf").asText())) throw new IllegalArgumentException();
        binary(wrap, "salt", passphrase ? 16 : 32, passphrase ? 16 : 32);
        binary(wrap, "nonce", 24, 24);
        binary(wrap, "ciphertext", 48, 48);
    }

    private static boolean integerEquals(JsonNode value, long expected) {
        return value.isIntegralNumber() && value.canConvertToLong() && value.longValue() == expected;
    }

    private static long positiveRevision(JsonNode value) {
        if (!value.isIntegralNumber() || !value.canConvertToLong() || value.longValue() < 1) {
            throw new IllegalArgumentException();
        }
        return value.longValue();
    }

    private static void header(JsonNode body, long revision) {
        if (!body.isObject() || !integerEquals(body.path("formatVersion"), 2)
                || !integerEquals(body.path("revision"), revision)) throw new IllegalArgumentException();
        binary(body, "vaultId", 16, 16);
        wrapper(body.path("passphraseWrap"), true);
        wrapper(body.path("recoveryWrap"), false);
    }

    private static void record(JsonNode body) {
        if (!body.isObject() || !integerEquals(body.path("formatVersion"), 2)) throw new IllegalArgumentException();
        binary(body, "recordId", 16, 16);
        binary(body, "nonce", 24, 24);
        if (binary(body, "ciphertext", -1, 65552).length < 16) throw new IllegalArgumentException();
    }

    @GetMapping
    public ResponseEntity<JsonNode> get(BearerTokenAuthentication auth) throws Exception {
        Optional<String> stored = jdbc.sql("SELECT header_json FROM vault_headers WHERE account_id = :account")
                .param("account", account(auth)).query(String.class).optional();
        return stored.isPresent() ? ResponseEntity.ok(json.readTree(stored.get())) : ResponseEntity.notFound().build();
    }

    @PostMapping
    @Transactional
    public ResponseEntity<?> create(@RequestBody JsonNode body, BearerTokenAuthentication auth) {
        try { header(body, 1); } catch (RuntimeException ex) { return ResponseEntity.badRequest().build(); }
        jdbc.sql("SELECT id FROM accounts WHERE id=:account FOR UPDATE")
                .param("account", account(auth)).query(Long.class).single();
        int count = jdbc.sql("INSERT INTO vault_headers(account_id,vault_id,revision,header_json) VALUES (:account,:vault,1,:header) ON CONFLICT DO NOTHING")
                .param("account", account(auth)).param("vault", body.path("vaultId").asText())
                .param("header", body.toString()).update();
        return count == 1 ? ResponseEntity.status(HttpStatus.CREATED).build() : ResponseEntity.status(HttpStatus.CONFLICT).build();
    }

    @PutMapping
    public ResponseEntity<?> replaceWrapper(@RequestParam long expectedRevision, @RequestBody JsonNode body, BearerTokenAuthentication auth) {
        if (expectedRevision < 1 || expectedRevision == Long.MAX_VALUE) return ResponseEntity.badRequest().build();
        try { header(body, expectedRevision + 1); } catch (RuntimeException ex) { return ResponseEntity.badRequest().build(); }
        Optional<String> stored = jdbc.sql("SELECT header_json FROM vault_headers WHERE account_id = :account")
                .param("account", account(auth)).query(String.class).optional();
        if (stored.isEmpty()) return ResponseEntity.status(HttpStatus.CONFLICT).build();
        try {
            JsonNode previous = json.readTree(stored.get());
            if (previous.path("revision").asLong() != expectedRevision
                    || !previous.path("vaultId").equals(body.path("vaultId"))
                    || !previous.path("recoveryWrap").equals(body.path("recoveryWrap"))) {
                return ResponseEntity.status(HttpStatus.CONFLICT).build();
            }
        } catch (Exception ex) { return ResponseEntity.status(HttpStatus.CONFLICT).build(); }
        int count = jdbc.sql("UPDATE vault_headers SET header_json=:header, revision=revision+1 WHERE account_id=:account AND vault_id=:vault AND revision=:expected")
                .param("header", body.toString()).param("account", account(auth)).param("vault", body.path("vaultId").asText())
                .param("expected", expectedRevision).update();
        return count == 1 ? ResponseEntity.noContent().build() : ResponseEntity.status(HttpStatus.CONFLICT).build();
    }

    private record StoredRecord(int formatVersion, String recordId, String nonce, String ciphertext, long revision) {}
    private record Snapshot(int snapshotVersion, JsonNode header, List<StoredRecord> records) {}

    private void bumpRevision(long accountId, String vaultId) {
        int count = jdbc.sql("UPDATE vault_headers SET revision=revision+1, header_json=jsonb_set(header_json::jsonb,'{revision}',to_jsonb(revision+1))::text WHERE account_id=:account AND vault_id=:vault")
                .param("account", accountId).param("vault", vaultId).update();
        if (count != 1) throw new IllegalStateException("Vault changed during record write.");
    }

    private boolean validVaultId(String vaultId) {
        try { binary(json.getNodeFactory().objectNode().put("id", vaultId), "id", 16, 16); return true; }
        catch (RuntimeException ex) { return false; }
    }

    private boolean lockVault(long accountId, String vaultId) {
        jdbc.sql("SELECT id FROM accounts WHERE id=:account FOR UPDATE")
                .param("account", accountId).query(Long.class).single();
        Optional<String> current = jdbc.sql("SELECT vault_id FROM vault_headers WHERE account_id=:account FOR UPDATE")
                .param("account", accountId).query(String.class).optional();
        return current.filter(vaultId::equals).isPresent();
    }

    @GetMapping("/export")
    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public ResponseEntity<Snapshot> export(BearerTokenAuthentication auth) throws Exception {
        Optional<String> stored = jdbc.sql("SELECT header_json FROM vault_headers WHERE account_id = :account")
                .param("account", account(auth)).query(String.class).optional();
        if (stored.isEmpty()) return ResponseEntity.notFound().build();
        List<StoredRecord> records = list(auth);
        return ResponseEntity.ok(new Snapshot(1, json.readTree(stored.get()), records));
    }

    @PostMapping("/restore")
    @Transactional
    public ResponseEntity<?> restore(@RequestParam long expectedRevision, @RequestBody JsonNode snapshot,
            BearerTokenAuthentication auth) {
        if (expectedRevision < 0 || expectedRevision == Long.MAX_VALUE) return ResponseEntity.badRequest().build();
        if (snapshot == null || !snapshot.isObject()) return ResponseEntity.badRequest().build();
        JsonNode importedHeader = snapshot.path("header");
        JsonNode importedRecords = snapshot.path("records");
        try {
            if (!integerEquals(snapshot.path("snapshotVersion"), 1) || !importedRecords.isArray()
                    || importedRecords.size() > 500) throw new IllegalArgumentException();
            long sourceRevision = positiveRevision(importedHeader.path("revision"));
            header(importedHeader, sourceRevision);
            HashSet<String> ids = new HashSet<>();
            for (JsonNode item : importedRecords) {
                record(item);
                positiveRevision(item.path("revision"));
                if (!ids.add(item.path("recordId").asText()))
                    throw new IllegalArgumentException();
            }
        } catch (RuntimeException ex) { return ResponseEntity.badRequest().build(); }

        long accountId = account(auth);
        jdbc.sql("SELECT id FROM accounts WHERE id=:account FOR UPDATE")
                .param("account", accountId).query(Long.class).single();
        Optional<Long> current = jdbc.sql("SELECT revision FROM vault_headers WHERE account_id=:account FOR UPDATE")
                .param("account", accountId).query(Long.class).optional();
        if (current.orElse(0L) != expectedRevision) return ResponseEntity.status(HttpStatus.CONFLICT).build();

        ObjectNode replacement = (ObjectNode) importedHeader.deepCopy();
        replacement.put("revision", expectedRevision + 1);
        String vaultId = importedHeader.path("vaultId").asText();
        jdbc.sql("DELETE FROM vault_records WHERE account_id=:account")
                .param("account", accountId).update();
        if (current.isPresent()) {
            int changed = jdbc.sql("UPDATE vault_headers SET vault_id=:vault,revision=:revision,header_json=:header WHERE account_id=:account AND revision=:expected")
                    .param("account", accountId).param("vault", vaultId).param("revision", expectedRevision + 1)
                    .param("header", replacement.toString()).param("expected", expectedRevision).update();
            if (changed != 1) throw new IllegalStateException("Vault changed during restore.");
        } else {
            jdbc.sql("INSERT INTO vault_headers(account_id,vault_id,revision,header_json) VALUES (:account,:vault,1,:header)")
                    .param("account", accountId).param("vault", vaultId).param("header", replacement.toString()).update();
        }
        for (JsonNode item : importedRecords) {
            jdbc.sql("INSERT INTO vault_records(account_id,record_id,vault_id,revision,nonce,ciphertext) VALUES (:account,:id,:vault,1,:nonce,:ciphertext)")
                    .param("account", accountId).param("id", item.path("recordId").asText())
                    .param("vault", vaultId).param("nonce", item.path("nonce").asText())
                    .param("ciphertext", item.path("ciphertext").asText()).update();
        }
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/records")
    public List<StoredRecord> list(BearerTokenAuthentication auth) {
        return jdbc.sql("SELECT 2 AS format_version, record_id, nonce, ciphertext, revision FROM vault_records WHERE account_id=:account ORDER BY record_id")
                .param("account", account(auth)).query(StoredRecord.class).list();
    }

    @PostMapping("/records")
    @Transactional
    public ResponseEntity<?> createRecord(@RequestParam String vaultId, @RequestBody JsonNode body, BearerTokenAuthentication auth) {
        try { record(body); } catch (RuntimeException ex) { return ResponseEntity.badRequest().build(); }
        if (!validVaultId(vaultId)) return ResponseEntity.badRequest().build();
        if (!lockVault(account(auth), vaultId)) return ResponseEntity.status(HttpStatus.CONFLICT).build();
        int count = jdbc.sql("INSERT INTO vault_records(account_id,record_id,vault_id,revision,nonce,ciphertext) SELECT account_id,:id,vault_id,1,:nonce,:ciphertext FROM vault_headers WHERE account_id=:account AND vault_id=:vault ON CONFLICT DO NOTHING")
                .param("id", body.path("recordId").asText()).param("nonce", body.path("nonce").asText())
                .param("ciphertext", body.path("ciphertext").asText()).param("account", account(auth))
                .param("vault", vaultId).update();
        if (count == 1) bumpRevision(account(auth), vaultId);
        return count == 1 ? ResponseEntity.status(HttpStatus.CREATED).build() : ResponseEntity.status(HttpStatus.CONFLICT).build();
    }

    @PutMapping("/records/{id}")
    @Transactional
    public ResponseEntity<?> updateRecord(@PathVariable String id, @RequestParam String vaultId, @RequestParam long expectedRevision, @RequestBody JsonNode body, BearerTokenAuthentication auth) {
        if (expectedRevision < 1) return ResponseEntity.badRequest().build();
        if (!validVaultId(vaultId)) return ResponseEntity.badRequest().build();
        if (!lockVault(account(auth), vaultId)) return ResponseEntity.status(HttpStatus.CONFLICT).build();
        try { record(body); binary(json.getNodeFactory().objectNode().put("id", id), "id", 16, 16); }
        catch (RuntimeException ex) { return ResponseEntity.badRequest().build(); }
        if (!id.equals(body.path("recordId").asText())) return ResponseEntity.badRequest().build();
        int count = jdbc.sql("UPDATE vault_records SET nonce=:nonce,ciphertext=:ciphertext,revision=revision+1 WHERE account_id=:account AND vault_id=:vault AND record_id=:id AND revision=:expected")
                .param("nonce", body.path("nonce").asText()).param("ciphertext", body.path("ciphertext").asText())
                .param("account", account(auth)).param("vault", vaultId).param("id", id).param("expected", expectedRevision).update();
        if (count == 1) bumpRevision(account(auth), vaultId);
        return count == 1 ? ResponseEntity.noContent().build() : ResponseEntity.status(HttpStatus.CONFLICT).build();
    }

    @DeleteMapping("/records/{id}")
    @Transactional
    public ResponseEntity<?> deleteRecord(@PathVariable String id, @RequestParam String vaultId, @RequestParam long expectedRevision, BearerTokenAuthentication auth) {
        if (expectedRevision < 1) return ResponseEntity.badRequest().build();
        if (!validVaultId(vaultId)) return ResponseEntity.badRequest().build();
        if (!lockVault(account(auth), vaultId)) return ResponseEntity.status(HttpStatus.CONFLICT).build();
        try { binary(json.getNodeFactory().objectNode().put("id", id), "id", 16, 16); }
        catch (RuntimeException ex) { return ResponseEntity.badRequest().build(); }
        int count = jdbc.sql("DELETE FROM vault_records WHERE account_id=:account AND vault_id=:vault AND record_id=:id AND revision=:expected")
                .param("account", account(auth)).param("vault", vaultId).param("id", id).param("expected", expectedRevision).update();
        if (count == 1) bumpRevision(account(auth), vaultId);
        return count == 1 ? ResponseEntity.noContent().build() : ResponseEntity.status(HttpStatus.CONFLICT).build();
    }
}
