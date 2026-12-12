package com.example.pinvault.server

import com.example.pinvault.server.store.DatabaseManager
import com.example.pinvault.server.store.inTransaction
import java.io.File
import java.sql.SQLException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * The server's connections are kept open and lent out again
 * (`DatabaseManager(keepOpen = true)`): what a holder leaves behind must not
 * reach the next holder, and a connection given back must not be usable
 * through an old reference.
 */
class ConnectionPoolTest {

    private lateinit var dir: File
    private lateinit var db: DatabaseManager

    @BeforeTest
    fun setUp() {
        dir = kotlin.io.path.createTempDirectory("pinvault-pool-").toFile()
        db = DatabaseManager(File(dir, "db.sqlite").path, keepOpen = true)
        db.connection().use { it.createStatement().use { s -> s.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)") } }
    }

    @AfterTest
    fun tearDown() {
        db.close()
        dir.deleteRecursively()
    }

    private fun count(): Int = db.connection().use { c ->
        c.createStatement().use { s -> s.executeQuery("SELECT COUNT(*) FROM t").use { rs -> rs.next(); rs.getInt(1) } }
    }

    @Test
    fun `a connection given back is lent out again instead of a new one being opened`() {
        val before = db.connectionsOpened()
        repeat(100) { count() }
        assertTrue(db.connectionsOpened() - before <= 1, "opened ${db.connectionsOpened() - before} for 100 sequential calls")
    }

    /**
     * Review 2026-12-12, A4: `inTransaction` rolled back only on an Exception.
     * An Error unwound into `finally`, whose `autoCommit = true` COMMITS an open
     * transaction under JDBC — half a transaction landed.
     */
    @Test
    fun `an Error inside a transaction rolls it back instead of committing half of it`() {
        class Boom : Error("boom")
        assertFailsWith<Boom> {
            db.immediateConnection().use { conn ->
                inTransaction(conn) {
                    conn.createStatement().use { it.executeUpdate("INSERT INTO t(v) VALUES('half')") }
                    throw Boom()
                }
            }
        }
        assertEquals(0, count(), "nothing of the transaction is kept")
    }

    @Test
    fun `a transaction left open is rolled back when the connection comes back`() {
        val c = db.connection()
        c.autoCommit = false
        c.createStatement().use { it.executeUpdate("INSERT INTO t(v) VALUES('uncommitted')") }
        c.close()
        assertEquals(0, count(), "the next holder must not see, or commit, the earlier holder's writes")
        db.connection().use { assertTrue(it.autoCommit, "auto-commit is back on") }
    }

    @Test
    fun `a statement left open is closed when the connection comes back`() {
        db.connection().use { it.createStatement().use { s -> s.executeUpdate("INSERT INTO t(v) VALUES('a'),('b')") } }
        val c = db.connection()
        val st = c.createStatement()
        val rs = st.executeQuery("SELECT v FROM t")
        rs.next()
        c.close()
        assertTrue(st.isClosed, "an unfinished statement would hold a read snapshot for the next holder")
    }

    @Test
    fun `an old reference cannot reach the connection after it was given back`() {
        val c = db.connection()
        c.close()
        assertTrue(c.isClosed)
        assertFailsWith<SQLException> { c.createStatement() }
        c.close() // twice is harmless
    }

    @Test
    fun `nested calls get their own connections and never wait`() {
        db.connection().use { outer ->
            outer.autoCommit = false
            db.connection().use { inner -> inner.createStatement().use { it.executeQuery("SELECT 1").use { rs -> rs.next() } } }
            outer.rollback()
        }
    }

    @Test
    fun `immediate transactions still serialize writers under the pool`() {
        val pool = Executors.newFixedThreadPool(8)
        val start = CountDownLatch(1)
        repeat(200) { i ->
            pool.submit {
                start.await()
                db.immediateConnection().use { c ->
                    inTransaction(c) {
                        val n = c.createStatement().use { s -> s.executeQuery("SELECT COUNT(*) FROM t").use { rs -> rs.next(); rs.getInt(1) } }
                        c.prepareStatement("INSERT INTO t(v) VALUES(?)").use { ps -> ps.setString(1, "row $i after $n"); ps.executeUpdate() }
                    }
                }
            }
        }
        start.countDown()
        pool.shutdown()
        assertTrue(pool.awaitTermination(60, TimeUnit.SECONDS))
        assertEquals(200, count())
    }

    @Test
    fun `a manager closed with connections lent out closes them when they come back`() {
        val c = db.connection()
        db.close()
        c.close()
        // A new connection still works (opened fresh, not kept).
        assertEquals(0, count())
    }
}
