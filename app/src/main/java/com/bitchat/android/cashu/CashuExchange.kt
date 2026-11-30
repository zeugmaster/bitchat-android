package com.bitchat.android.cashu

import android.util.Base64
import org.json.JSONObject
import java.security.SecureRandom

data class CashuControl(val kind: String, val id: String, val nonce: ByteArray? = null) {
    fun encode(): ByteArray = JSONObject().put("v", 2).put("kind", kind).put("id", id).apply {
        nonce?.let { put("nonce", Base64.encodeToString(it, Base64.NO_WRAP)) }
    }.toString().toByteArray()

    companion object {
        fun decode(data: ByteArray): CashuControl? = runCatching {
            require(data.size <= 1024)
            val json = JSONObject(String(data))
            require(json.getInt("v") == 2)
            val kind = json.getString("kind")
            val id = json.getString("id")
            require(id.matches(Regex("[0-9a-f]{32}")) && kind in listOf("request", "challenge"))
            val nonce = if (kind == "challenge") Base64.decode(json.getString("nonce"), Base64.NO_WRAP).also { require(it.size == 32) } else null
            CashuControl(kind, id, nonce)
        }.getOrNull()
    }
}

/** A token stays assigned to this recipient across failed signing, restarts and retries. */
data class CashuOutgoing(val peerKey: ByteArray, val token: String) {
    fun encode(): ByteArray = JSONObject().put("peerKey", Base64.encodeToString(peerKey, Base64.NO_WRAP)).put("token", token).toString().toByteArray()
    companion object {
        fun decode(data: ByteArray): CashuOutgoing? = runCatching {
            val json = JSONObject(String(data))
            val token = if (json.has("token")) json.getString("token") else {
                // Preserve recipient-bound v1 outboxes; upgrade only the attestation envelope.
                JSONObject(String(Base64.decode(json.getString("payload"), Base64.NO_WRAP))).getString("token")
            }
            CashuOutgoing(Base64.decode(json.getString("peerKey"), Base64.NO_WRAP).also { require(it.size == 32) }, token)
        }.getOrNull()
        fun token(data: ByteArray): String? = decode(data)?.token ?: String(data).takeIf { it.startsWith("cashuA") }
    }
}

class CashuChallenges {
    private data class Entry(val peer: ByteArray, val nonce: ByteArray, val deadline: Long)
    private val entries = mutableMapOf<String, Entry>()

    @Synchronized fun issue(id: String, peer: ByteArray, now: Long, random: () -> ByteArray = { ByteArray(32).also { SecureRandom().nextBytes(it) } }): ByteArray {
        entries.entries.removeAll { it.value.deadline < now }
        entries[id]?.let { require(it.peer.contentEquals(peer)); return it.nonce.copyOf() }
        require(entries.size < 64)
        val nonce = random().also { require(it.size == 32) }.copyOf()
        entries[id] = Entry(peer.copyOf(), nonce, now + CashuTrust.CHALLENGE_MS)
        return nonce.copyOf()
    }

    @Synchronized fun consume(id: String, peer: ByteArray, nonce: ByteArray, now: Long) {
        val entry = entries[id] ?: throw CashuAttestationException("request a fresh payment challenge")
        if (now > entry.deadline || !entry.peer.contentEquals(peer) || !entry.nonce.contentEquals(nonce)) throw CashuAttestationException("invalid or expired payment challenge")
        entries.remove(id)
    }
}
