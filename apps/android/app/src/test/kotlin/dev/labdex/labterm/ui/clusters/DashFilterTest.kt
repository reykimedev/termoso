package dev.labdex.labterm.ui.clusters

import dev.labdex.labterm.core.DashCellItem
import dev.labdex.labterm.core.DashColumnItem
import dev.labdex.labterm.core.DashRowItem
import dev.labdex.labterm.core.DashState
import org.junit.Assert.assertEquals
import org.junit.Test

class DashFilterTest {
    private val columns = listOf(
        DashColumnItem("namespace", "Namespace", false),
        DashColumnItem("name", "Name", false),
        DashColumnItem("status", "Status", false),
    )

    private fun row(id: String, ns: String, name: String, status: String, state: DashState = DashState.OK) =
        DashRowItem(id, state, listOf(DashCellItem(ns, null, null), DashCellItem(name, null, null), DashCellItem(status, null, null)), emptyList())

    private val rows = listOf(
        row("a", "kube-system", "coredns-1", "Running"),
        row("b", "default", "web-1", "CrashLoopBackOff", DashState.FAILING),
        row("c", "default", "job-1", "Completed"),
    )

    private fun f(q: String, values: Set<String> = emptySet(), problems: Boolean = false) =
        filterRows(columns, rows, 0, q, values, problems).map { it.id }

    @Test
    fun parsesTerms() {
        assertEquals(
            listOf(FilterTerm("ns", "default", false), FilterTerm("status", "crash loop", true), FilterTerm(null, "web", false)),
            parseQuery("ns:default -status:\"crash loop\" web"),
        )
    }

    @Test
    fun filters() {
        assertEquals(listOf("b", "c"), f("default 1"))
        assertEquals(listOf("a"), f("ns:kube"))
        assertEquals(listOf("a", "b"), f("-completed"))
        assertEquals(emptyList<String>(), f("nope:x"))
        assertEquals(listOf("b", "c"), f("", setOf("default")))
        assertEquals(listOf("b"), f("", problems = true))
    }

    @Test
    fun copiesRows() {
        assertEquals("Namespace\tName\tStatus\nkube-system\tcoredns-1\tRunning\n", rowsAsTsv(columns, rows.take(1)))
    }
}
