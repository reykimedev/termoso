package dev.labdex.labterm.ui.clusters

import dev.labdex.labterm.core.DashCellItem
import dev.labdex.labterm.core.DashColumnItem
import dev.labdex.labterm.core.DashDetailItem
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
        DashRowItem(
            id, state,
            listOf(DashCellItem(ns, null, null), DashCellItem(name, null, null), DashCellItem(status, null, null)),
            emptyList(), null, emptyList(),
        )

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

    @Test
    fun comparesNumbersStatesAndDetails() {
        val cols = listOf(DashColumnItem("name", "Name", false), DashColumnItem("age", "Age", true))
        fun r(id: String, age: Double, state: DashState) = DashRowItem(
            id, state, listOf(DashCellItem(id, null, null), DashCellItem("", null, age)),
            listOf(DashDetailItem("Image", "$id-image:1")), null, emptyList(),
        )
        val all = listOf(r("a", 60.0, DashState.OK), r("b", 7200.0, DashState.FAILING), r("c", 90000.0, DashState.WARNING))
        fun q(text: String) = filterRows(cols, all, null, text, emptySet(), false).map { it.id }
        assertEquals(listOf("a"), q("age:<2h"))
        assertEquals(listOf("b", "c"), q("age:>=2h"))
        assertEquals(listOf("a", "c"), q("name:a|c"))
        assertEquals(listOf("b", "c"), q("state:failing|warning"))
        assertEquals(listOf("b"), q("b-image"))
        assertEquals(0.25, parseAmount("250m", "cpu")!!, 1e-9)
        assertEquals(null, parseAmount("5x", "age"))
    }

    @Test
    fun groupsAndPages() {
        val groups = groupRows(rows, 0)
        assertEquals(listOf("default", "kube-system"), groups.map { it.value })
        assertEquals(DashState.FAILING, groups[0].state)
        fun show(closed: Set<String>, page: Int, size: Int) = entriesPage(groupedEntries(groups, closed), page, size).map {
            when (it) {
                is DashEntry.Header -> "[${it.group.value}]"
                is DashEntry.Item -> it.row.id
            }
        }
        assertEquals(listOf("[default]", "b", "c", "[kube-system]", "a"), show(emptySet(), 0, 10))
        assertEquals(listOf("[default]", "c", "[kube-system]"), show(emptySet(), 1, 2))
        assertEquals(listOf("[default]", "[kube-system]", "a"), show(setOf("default"), 0, 10))
    }

    @Test
    fun readsObjects() {
        assertEquals(ObjectRef("Pod", "app", "web-1"), parseObject("Pod/app/web-1"))
        assertEquals(ObjectRef("Node", null, "w-1"), parseObject("Node/w-1"))
        val pod = rows[1].copy(`object` = "Pod/app/web-1", related = listOf("Node/w-1"))
        assertEquals(false, pod.isAbout())
        assertEquals(true, pod.copy(related = listOf("Pod/app/web-1")).isAbout())
    }
}
