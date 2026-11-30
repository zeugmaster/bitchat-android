package com.bitchat.android.cashu

import android.content.Context
import android.util.Base64
import com.bitchat.android.BuildConfig
import com.bitchat.android.identity.SecureIdentityStateManager
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.cashudevkit.Amount
import org.cashudevkit.CurrencyUnit
import org.cashudevkit.Id
import org.cashudevkit.MintUrl
import org.cashudevkit.PaymentMethod
import org.cashudevkit.Proof
import org.cashudevkit.ProofDleq
import org.cashudevkit.ProofInfo
import org.cashudevkit.ProofState
import org.cashudevkit.PublicKey
import org.cashudevkit.QuoteState
import org.cashudevkit.ReceiveOptions
import org.cashudevkit.SplitTarget
import org.cashudevkit.Wallet
import org.cashudevkit.WalletConfig
import org.cashudevkit.WalletDatabase
import org.cashudevkit.WalletDbBackend
import org.cashudevkit.createWalletDb
import org.cashudevkit.customWalletStore
import org.cashudevkit.generateMnemonic
import org.cashudevkit.proofY
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * Single-mint Cashu wallet on top of CDK, shaped for offline payments:
 *  - proofs are kept in complete 1…512 denomination sets so exact amounts can be paid without
 *    contacting the mint;
 *  - sending removes the proofs from the database (no change, no reclaim);
 *  - offline-received tokens are verified locally (NUT-12 DLEQ) and held as pending until they
 *    can be swapped at the mint.
 * There is deliberately no seed backup/restore: restoring would re-issue proofs this device
 * already gave away.
 */
object CashuWallet {
    /** One complete denomination set; its sum is the largest exact offline payment. */
    val SET_AMOUNTS: List<Long> = (0..9).map { 1L shl it }
    val MAX_OFFLINE_AMOUNT: Long = SET_AMOUNTS.sum()

    private const val DEFAULT_MINT = "https://mint.macadamia.cash"
    private const val MNEMONIC_KEY = "cashu_mnemonic"
    private const val KV = "bitchat"

    class WalletException(message: String) : Exception(message)

    /** An offline-received token waiting to be swapped at the mint. */
    data class Pending(val id: String, val token: String, val sender: String, val amount: Long, val doubleSpent: Boolean = false, val receipt: String? = null)

    data class Summary(val balance: Long, val pending: Long, val doubleSpent: List<Pending>)

    private class Opened(val wallet: Wallet, val db: WalletDatabase, val mint: String)

    private val mutex = Mutex()
    private var opened: Opened? = null

    fun mintUrl(context: Context): String {
        if (BuildConfig.DEBUG) {
            context.getSharedPreferences("cashu_debug", Context.MODE_PRIVATE).getString("mint", null)
                ?.takeIf { it.isNotEmpty() }?.let { return it }
        }
        return DEFAULT_MINT
    }

    private fun directory(context: Context) = File(context.noBackupFilesDir, "cashu")

    /** True once the wallet has been used; nothing touches the mint or disk before that. */
    fun exists(context: Context): Boolean = directory(context).exists()

    // region Pure helpers

    /**
     * Denominations to request for [incoming] sats so the wallet ends up with as many complete
     * sets as its new total allows. The mint splits any remainder.
     */
    fun splitTarget(incoming: Long, have: Map<Long, Int>): List<Long> {
        val total = incoming + have.entries.sumOf { it.key * it.value }
        val sets = (total / MAX_OFFLINE_AMOUNT).toInt()
        var remaining = incoming
        val target = mutableListOf<Long>()
        for (amount in SET_AMOUNTS.reversed()) {
            var missing = sets - (have[amount] ?: 0)
            while (missing > 0 && remaining >= amount) {
                target += amount
                remaining -= amount
                missing--
            }
        }
        return target
    }

    /**
     * Indices of proofs summing exactly to [amount]. Mint denominations are powers of two, so
     * largest-first finds an exact subset whenever one exists.
     */
    fun selectExact(amount: Long, amounts: List<Long>): List<Int>? {
        var remaining = amount
        val picked = mutableListOf<Int>()
        for (index in amounts.indices.sortedByDescending { amounts[it] }) {
            if (amounts[index] <= remaining) {
                picked += index
                remaining -= amounts[index]
            }
        }
        return if (remaining == 0L) picked else null
    }

    /** Mint swap fee for spending [proofCount] inputs of a keyset. */
    fun fee(proofCount: Int, feePpk: Long): Long = (proofCount * feePpk + 999) / 1000

    private const val B64 = Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP

    fun encodeToken(mint: String, proofs: List<Proof>): String {
        val array = JSONArray()
        for (proof in proofs) {
            val entry = JSONObject().put("amount", proof.amount.value.toLong()).put("id", proof.keysetId)
                .put("secret", proof.secret).put("C", proof.c)
            proof.dleq?.let { entry.put("dleq", JSONObject().put("e", it.e).put("s", it.s).put("r", it.r)) }
            array.put(entry)
        }
        val json = JSONObject().put("unit", "sat")
            .put("token", JSONArray().put(JSONObject().put("mint", mint).put("proofs", array)))
        return "cashuA" + Base64.encodeToString(json.toString().toByteArray(), B64)
    }

    /** Parses a single-mint V3 (`cashuA`) token as produced by [encodeToken]. */
    fun decodeToken(token: String): Pair<String, List<Proof>>? = runCatching {
        require(token.startsWith("cashuA"))
        val json = JSONObject(String(Base64.decode(token.substring(6), B64)))
        require(json.optString("unit", "sat") == "sat")
        val entries = json.getJSONArray("token")
        require(entries.length() == 1)
        val raw = entries.getJSONObject(0).getJSONArray("proofs")
        require(raw.length() > 0)
        val proofs = (0 until raw.length()).map { index ->
            val item = raw.getJSONObject(index)
            val amount = item.getLong("amount")
            require(amount in 1..MAX_OFFLINE_AMOUNT)
            val dleq = item.optJSONObject("dleq")?.let { ProofDleq(it.getString("e"), it.getString("s"), it.getString("r")) }
            Proof(Amount(amount.toULong()), item.getString("secret"), item.getString("C"), item.getString("id"), null, dleq, null)
        }
        entries.getJSONObject(0).getString("mint") to proofs
    }.getOrNull()

    // endregion

    private fun open(context: Context): Opened {
        val mint = mintUrl(context)
        opened?.takeIf { it.mint == mint }?.let { return it }
        val dir = directory(context).apply { mkdirs() }
        val secure = SecureIdentityStateManager(context)
        val mnemonic = secure.getSecureValue(MNEMONIC_KEY) ?: generateMnemonic().also { secure.storeSecureValue(MNEMONIC_KEY, it) }
        val host = android.net.Uri.parse(mint).host ?: "mint"
        val db = createWalletDb(WalletDbBackend.Sqlite(File(dir, "wallet-$host.sqlite").path))
        val wallet = Wallet(mint, CurrencyUnit.Sat, mnemonic, customWalletStore(db), WalletConfig(null))
        return Opened(wallet, db, mint).also { opened = it }
    }

    private suspend fun unspent(o: Opened): List<ProofInfo> {
        // A crash after reserving an outbox but before deleting proofs must not make them spendable again.
        val reserved = o.db.kvList(KV, "outbox").flatMap { id ->
            o.db.kvRead(KV, "outbox", id)?.let(CashuOutgoing::token)?.let(::decodeToken)?.second.orEmpty()
        }.map { it.secret }.toSet()
        return o.db.getProofs(MintUrl(o.mint), CurrencyUnit.Sat, listOf(ProofState.UNSPENT), null).filter { it.proof.secret !in reserved }
    }

    private suspend fun inventory(o: Opened): Map<Long, Int> =
        unspent(o).groupingBy { it.proof.amount.value.toLong() }.eachCount()

    private fun amounts(values: List<Long>) = SplitTarget.Values(values.map { Amount(it.toULong()) })

    // region Balance & funding

    suspend fun summary(context: Context): Summary = mutex.withLock {
        val o = open(context)
        val pending = pendingTokens(o)
        Summary(
            balance = unspent(o).sumOf { it.proof.amount.value.toLong() },
            pending = pending.filter { !it.doubleSpent }.sumOf { it.amount },
            doubleSpent = pending.filter { it.doubleSpent }
        )
    }

    /** Caches the mint's keysets/keys so offline receive can verify signatures. Needs network. */
    suspend fun refreshMintKeys(context: Context) = mutex.withLock {
        val o = open(context)
        for (keyset in o.wallet.refreshKeysets()) o.wallet.loadKeysetKeys(keyset.id)
    }

    /** Returns a bolt11 invoice; paying it lets [claimFunding] mint the ecash. */
    suspend fun fundingInvoice(context: Context, amount: Long): String = mutex.withLock {
        open(context).wallet.mintQuote(PaymentMethod.Bolt11, Amount(amount.toULong()), null, null).request
    }

    /** Mints every paid funding invoice into complete denomination sets. Returns sats minted. */
    suspend fun claimFunding(context: Context): Long = mutex.withLock {
        val o = open(context)
        var minted = 0L
        for (quote in o.db.getMintQuotes()) {
            if (quote.mintUrl.url != o.mint) continue
            val state = runCatching { o.wallet.checkMintQuote(quote.id).state }.getOrDefault(quote.state)
            val amount = quote.amount?.value?.toLong()
            if (state == QuoteState.PAID && amount != null) {
                val proofs = o.wallet.mint(quote.id, amounts(splitTarget(amount, inventory(o))), null)
                minted += proofs.sumOf { it.amount.value.toLong() }
            }
            if (state == QuoteState.ISSUED || state == QuoteState.PAID || quote.expiry.toLong() < System.currentTimeMillis() / 1000) {
                runCatching { o.db.removeMintQuote(quote.id) }
            }
        }
        minted
    }

    // endregion

    // region Sending

    /**
     * Removes proofs worth exactly [amount] from the wallet and returns them as a token. The
     * token is parked in the outbox first so a crash between "deleted" and "delivered" cannot
     * lose it. Its recipient stays bound across retries; [markDelivered] clears it.
     * The proofs never return to the balance.
     */
    suspend fun takeToken(context: Context, amount: Long, id: String, receiverKey: ByteArray): String = mutex.withLock {
        if (amount <= 0 || amount > MAX_OFFLINE_AMOUNT) throw WalletException("offline payments are limited to $MAX_OFFLINE_AMOUNT sat")
        val o = open(context)
        val candidates = unspent(o).filter { it.proof.dleq != null }
        val picked = selectExact(amount, candidates.map { it.proof.amount.value.toLong() })
            ?: throw WalletException("can't make that exact amount from the ecash on this device — top up or settle while online")
        val chosen = picked.map { candidates[it] }
        val token = encodeToken(o.mint, chosen.map { it.proof })
        o.db.kvWrite(KV, "outbox", id, CashuOutgoing(receiverKey, token).encode())
        o.db.updateProofs(emptyList(), chosen.map { it.y })
        token
    }

    suspend fun setOutbox(context: Context, id: String, data: ByteArray) = mutex.withLock {
        open(context).db.kvWrite(KV, "outbox", id, data)
    }

    suspend fun markDelivered(context: Context, id: String) = mutex.withLock {
        runCatching {
            val o = open(context)
            val data = o.db.kvRead(KV, "outbox", id) ?: return@runCatching
            val token = CashuOutgoing.token(data) ?: throw WalletException("unreadable payment outbox")
            val proofs = decodeToken(token)?.second ?: throw WalletException("unreadable payment token")
            // Complete deletion even when the original debit crashed after writing its outbox.
            o.db.updateProofs(emptyList(), proofs.map { PublicKey(proofY(it)) })
            o.db.kvRemove(KV, "outbox", id)
        }
        Unit
    }

    /** Payments removed from the balance whose delivery was never confirmed. */
    suspend fun undelivered(context: Context): Map<String, ByteArray> = mutex.withLock {
        val o = open(context)
        o.db.kvList(KV, "outbox").mapNotNull { key -> o.db.kvRead(KV, "outbox", key)?.let { key to it } }.toMap()
    }

    // endregion

    // region Receiving

    private suspend fun pendingTokens(o: Opened): List<Pending> =
        o.db.kvList(KV, "pending").mapNotNull { key ->
            o.db.kvRead(KV, "pending", key)?.let { data ->
                runCatching {
                    val json = JSONObject(String(data))
                    Pending(json.getString("id"), json.getString("token"), json.getString("sender"), json.getLong("amount"), json.optBoolean("doubleSpent"), json.optString("receipt").takeIf { it.isNotEmpty() })
                }.getOrNull()
            }
        }

    private suspend fun store(o: Opened, pending: Pending) {
        val json = JSONObject().put("id", pending.id).put("token", pending.token).put("sender", pending.sender)
            .put("amount", pending.amount).put("doubleSpent", pending.doubleSpent)
            .put("receipt", pending.receipt)
        o.db.kvWrite(KV, "pending", pending.id, json.toString().toByteArray())
    }

    /**
     * Verifies a token without the network (right mint, mint signature on every proof, not seen
     * before) and parks it as pending. Returns its face value.
     */
    suspend fun acceptOffline(context: Context, token: String, id: String, sender: String, senderKey: ByteArray): Long = mutex.withLock {
        val o = open(context)
        val (mint, proofs) = decodeToken(token) ?: throw WalletException("malformed ecash token")
        if (mint != o.mint) throw WalletException("ecash is from a different mint")
        val keyCache = mutableMapOf<String, Map<ULong, String>?>()
        for (proof in proofs) {
            val dleq = proof.dleq ?: throw WalletException("ecash carries no mint signature proof")
            val keys = keyCache.getOrPut(proof.keysetId) { runCatching { o.db.getKeys(Id(proof.keysetId))?.keys }.getOrNull() }
            val mintKey = keys?.get(proof.amount.value)
                ?: throw WalletException("mint keys not cached yet — open the wallet once while online")
            if (!CashuDleq.verify(proof.secret, proof.c, dleq.e, dleq.s, dleq.r, mintKey)) {
                throw WalletException("ecash is not signed by the mint")
            }
        }
        val amount = proofs.sumOf { it.amount.value.toLong() }
        // A resent payment (lost ack) must not be parked twice, even after it settled.
        val receipt = CashuDleq.sha256(senderKey + token.toByteArray())
        o.db.kvRead(KV, "seen", id)?.let {
            if (!it.contentEquals(receipt)) throw WalletException("payment ID reused with different ecash")
            return@withLock amount
        }
        if (proofs.map { it.secret }.toSet().size != proofs.size || amount > MAX_OFFLINE_AMOUNT) throw WalletException("invalid proof set")
        val existing = pendingTokens(o)
        existing.firstOrNull { it.id == id }?.let {
            if (it.receipt != Base64.encodeToString(receipt, Base64.NO_WRAP)) throw WalletException("payment ID reused with different ecash")
            return@withLock amount
        }
        val seenSecrets = existing.flatMap { decodeToken(it.token)?.second.orEmpty() }.map { it.secret }.toSet()
        val known = o.db.getProofsByYs(proofs.map { PublicKey(proofY(it)) })
        if (proofs.any { it.secret in seenSecrets } || known.isNotEmpty()) throw WalletException("this ecash was already received")
        store(o, Pending(id, token, sender, amount, receipt = Base64.encodeToString(receipt, Base64.NO_WRAP)))
        o.db.kvWrite(KV, "seen", id, receipt)
        amount
    }

    suspend fun hasReceived(context: Context, id: String, token: String, senderKey: ByteArray): Boolean = mutex.withLock {
        val o = open(context)
        val receipt = CashuDleq.sha256(senderKey + token.toByteArray())
        o.db.kvRead(KV, "seen", id)?.contentEquals(receipt) == true ||
            pendingTokens(o).any { it.id == id && it.receipt == Base64.encodeToString(receipt, Base64.NO_WRAP) }
    }

    private suspend fun fee(o: Opened, proofs: List<Proof>): Long =
        (proofs.groupBy { it.keysetId }.entries.sumOf { (keyset, group) -> 
            // Cached keyset first: the wallet call can wait on the mint, which stalls offline receive.
            val ppk = runCatching { o.db.getKeysetById(Id(keyset))?.inputFeePpk }.getOrNull() ?: o.wallet.getKeysetFeesById(keyset)
            group.size * ppk.toLong()
        } + 999) / 1000

    /** Fee the mint will take when [token] is settled on its own. */
    suspend fun settleFee(context: Context, token: String): Long = mutex.withLock {
        runCatching { fee(open(context), decodeToken(token)!!.second) }.getOrDefault(0)
    }

    /**
     * Swaps all pending tokens at the mint in one batch (one fee for the lot). Tokens the mint
     * reports as already spent are flagged, not retried. Returns the sats that landed in the
     * balance. Needs network.
     */
    suspend fun settle(context: Context): Long = mutex.withLock {
        val o = open(context)
        val live = mutableListOf<Pending>()
        val proofs = mutableListOf<Proof>()
        for (pending in pendingTokens(o)) {
            if (pending.doubleSpent) continue
            // Recover a crash after storing the token but before storing its durable receipt.
            pending.receipt?.let { o.db.kvWrite(KV, "seen", pending.id, Base64.decode(it, Base64.NO_WRAP)) }
            val tokenProofs = decodeToken(pending.token)?.second ?: continue
            if (o.wallet.checkProofsSpent(tokenProofs).any { it }) {
                store(o, pending.copy(doubleSpent = true))
            } else {
                live += pending
                proofs += tokenProofs
            }
        }
        val gross = proofs.sumOf { it.amount.value.toLong() }
        val fee = fee(o, proofs)
        // Dust stays pending until a later batch makes it worth more than its fee.
        if (gross <= fee) return@withLock 0L
        val options = ReceiveOptions(amounts(splitTarget(gross - fee, inventory(o))), emptyList(), emptyList(), emptyMap())
        val received = o.wallet.receiveProofs(proofs, options, null, null)
        for (pending in live) runCatching { o.db.kvRemove(KV, "pending", pending.id) }
        received.value.toLong()
    }

    // endregion

    /**
     * Erases everything except the bare ecash (proofs, pending and undelivered tokens) and public
     * mint keys: history, invoices and the seed go. The ecash stays because without seed restore
     * there is no other copy of the money.
     */
    suspend fun panicWipe(context: Context) = mutex.withLock {
        if (!exists(context)) return@withLock
        runCatching {
            val o = open(context)
            for (transaction in o.db.listTransactions(null, null, null)) runCatching { o.db.removeTransaction(transaction.id) }
            for (quote in o.db.getMintQuotes()) runCatching { o.db.removeMintQuote(quote.id) }
        }
        SecureIdentityStateManager(context).removeSecureValue(MNEMONIC_KEY)
        opened = null
    }
}
