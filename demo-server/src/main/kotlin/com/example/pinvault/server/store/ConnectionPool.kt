package com.example.pinvault.server.store

import java.lang.reflect.InvocationHandler
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.lang.reflect.Proxy
import java.sql.Connection
import java.sql.SQLException
import java.sql.Statement
import java.util.concurrent.ConcurrentLinkedDeque
import java.util.concurrent.atomic.AtomicInteger

/**
 * SQLite connections kept open and handed out again.
 *
 * Opening a connection costs far more than the query it is opened for:
 * sqlite-jdbc opens the file, applies the per-connection PRAGMAs, reads the
 * whole schema on the first statement and prepares every statement anew —
 * about 0.2 ms, against ~7 µs for the same query on a connection that is
 * already open (measured 2026-12-10 on the server's own schema). The stores
 * open one per call (`db.connection().use { … }`), several per device round.
 *
 * [borrow] returns an idle connection, or opens one when none is idle: the
 * pool never makes a caller wait, so a caller that holds a connection and
 * asks for a second one (nested store calls) cannot deadlock. At most
 * [maxIdle] connections are kept when they come back; the rest are closed.
 *
 * What a caller gets is a stand-in for the connection: `close()` gives it
 * back instead of closing it, and every other call after that fails, so a
 * caller that kept its reference cannot reach a connection another caller
 * now holds. When it comes back, a transaction left open is rolled back,
 * auto-commit is turned back on and every statement made through it that is
 * still open is closed — an unfinished statement would hold a read snapshot
 * (stale reads for the next holder, and no WAL checkpoint past it).
 */
internal class ConnectionPool(
    private val open: () -> Connection,
    private val maxIdle: Int
) : AutoCloseable {

    private val idle = ConcurrentLinkedDeque<Connection>()
    private val idleCount = AtomicInteger()

    @Volatile
    private var closed = false

    /** Connections opened since start (for tests and the status page). */
    val opened = AtomicInteger()

    fun borrow(): Connection {
        while (true) {
            val real = idle.pollFirst()
            if (real == null) {
                opened.incrementAndGet()
                return stand(open())
            }
            idleCount.decrementAndGet()
            if (runCatching { !real.isClosed }.getOrDefault(false)) return stand(real)
        }
    }

    private fun stand(real: Connection): Connection {
        val handler = Lent(real)
        return Proxy.newProxyInstance(Connection::class.java.classLoader, arrayOf(Connection::class.java), handler) as Connection
    }

    private fun giveBack(real: Connection, statements: List<Statement>) {
        val reusable = !closed && runCatching {
            statements.forEach { if (!it.isClosed) it.close() }
            if (!real.autoCommit) {
                real.rollback()
                real.autoCommit = true
            }
            real.clearWarnings()
            !real.isClosed
        }.getOrDefault(false)
        if (reusable && idleCount.incrementAndGet() <= maxIdle) {
            idle.offerFirst(real)
            // A close() racing with this one could have missed it.
            if (closed) closeIdle()
        } else {
            if (reusable) idleCount.decrementAndGet()
            runCatching { real.close() }
        }
    }

    private fun closeIdle() {
        while (true) {
            val real = idle.pollFirst() ?: break
            idleCount.decrementAndGet()
            runCatching { real.close() }
        }
    }

    /** Closes the idle connections; connections lent out are closed when they come back. */
    override fun close() {
        closed = true
        closeIdle()
    }

    /** One loan: the connection until its holder calls close(). */
    private inner class Lent(private val real: Connection) : InvocationHandler {
        @Volatile
        private var returned = false
        private val statements = ArrayList<Statement>()

        override fun invoke(proxy: Any, method: Method, args: Array<out Any?>?): Any? {
            when (method.name) {
                "close" -> if (method.parameterCount == 0) {
                    val made = synchronized(this) {
                        if (returned) return null
                        returned = true
                        statements.toList().also { statements.clear() }
                    }
                    giveBack(real, made)
                    return null
                }
                "isClosed" -> if (method.parameterCount == 0) return returned || real.isClosed
                "equals" -> if (method.parameterCount == 1) return proxy === args?.get(0)
                "hashCode" -> if (method.parameterCount == 0) return System.identityHashCode(proxy)
                "toString" -> if (method.parameterCount == 0) return "pooled ${real}${if (returned) " (returned)" else ""}"
            }
            if (returned) throw SQLException("This connection was given back to the pool (close() was called).")
            val result = try {
                method.invoke(real, *(args ?: emptyArray()))
            } catch (e: InvocationTargetException) {
                throw e.targetException
            }
            if (result is Statement) synchronized(this) { statements += result }
            return result
        }
    }
}
