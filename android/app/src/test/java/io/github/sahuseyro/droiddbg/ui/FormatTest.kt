package io.github.sahuseyro.droiddbg.ui

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class FormatTest {
    private fun bytes(vararg values: Int) = ByteArray(values.size) { values[it].toByte() }

    @Test
    fun hexPatterns() {
        assertArrayEquals(bytes(0xde, 0xad, 0xbe, 0xef), encodePattern(PatternKind.Hex, "de ad BE ef"))
        assertArrayEquals(bytes(0x00, 0xff), encodePattern(PatternKind.Hex, "00ff"))
        assertNull(encodePattern(PatternKind.Hex, "abc"))
        assertNull(encodePattern(PatternKind.Hex, "zz"))
        assertNull(encodePattern(PatternKind.Hex, "   "))
    }

    @Test
    fun aSignatureIsReadTheWaysItIsWritten() {
        val spaced = parseSignature("fd 7b ?? a9 4? ?f")!!
        assertArrayEquals(bytes(0xfd, 0x7b, 0x00, 0xa9, 0x40, 0x0f), spaced.pattern)
        assertArrayEquals(bytes(0xff, 0xff, 0x00, 0xff, 0xf0, 0x0f), spaced.mask)
        assertEquals(false, spaced.exact)
        assertEquals(true, spaced.anchored)
        // Run together, with single marks, commas, capitals and 0x.
        for (same in listOf("fd7b??a94??f", "FD 7B ? A9 4? ?F", "0xfd, 0x7b, ??, 0xa9, 0x4?, 0x?f", "  fd7b ??a9\n4??f ")) {
            val read = parseSignature(same)!!
            assertArrayEquals(same, spaced.pattern, read.pattern)
            assertArrayEquals(same, spaced.mask, read.mask)
        }
        assertEquals("fd 7b ?? a9 …", spaced.preview(4))
        assertEquals("fd 7b ?? a9 4? ?f", spaced.preview())
        // What the daemon is sent: the pattern, then the mask.
        assertArrayEquals(spaced.pattern + spaced.mask, spaced.payload)

        val plain = parseSignature("de ad be ef")!!
        assertEquals(true, plain.exact)
        assertArrayEquals(Signature(bytes(0xde, 0xad, 0xbe, 0xef)).mask, plain.mask)
        // Every byte open: read, but nothing to look for.
        assertEquals(false, parseSignature("?? 4? ?1")!!.anchored)
        for (bad in listOf("", " , ", "abc", "4", "12 3g", "0x", "dé", "١٢")) {
            assertNull(bad, parseSignature(bad))
        }
    }

    @Test
    fun numbersAreLittleEndian() {
        assertArrayEquals(bytes(0x39, 0x05, 0, 0), encodePattern(PatternKind.Int32, "1337"))
        assertArrayEquals(bytes(0xff, 0xff, 0xff, 0xff), encodePattern(PatternKind.Int32, "-1"))
        // Values above Int.MAX_VALUE are accepted as unsigned.
        assertArrayEquals(bytes(0xff, 0xff, 0xff, 0xff), encodePattern(PatternKind.Int32, "4294967295"))
        assertArrayEquals(bytes(1, 0, 0, 0, 0, 0, 0, 0), encodePattern(PatternKind.Int64, "1"))
        assertArrayEquals(bytes(0, 0, 0x80, 0x3f), encodePattern(PatternKind.Float, "1.0"))
        assertArrayEquals(bytes(0, 0, 0, 0, 0, 0, 0xf0, 0x3f), encodePattern(PatternKind.Double, "1"))
        assertNull(encodePattern(PatternKind.Int32, "4294967296"))
        assertNull(encodePattern(PatternKind.Float, "NaN"))
        assertNull(encodePattern(PatternKind.Int64, "twelve"))
    }

    @Test
    fun textKeepsInnerSpaces() {
        assertArrayEquals("a b".encodeToByteArray(), encodePattern(PatternKind.Text, "a b"))
    }

    @Test
    fun addresses() {
        assertEquals(0x7b2c4d1000uL, parseAddress("0x7b2c4d1000"))
        assertEquals(0x7b2c4d1000uL, parseAddress(" 7B2C4D1000 "))
        assertEquals(ULong.MAX_VALUE, parseAddress("ffffffffffffffff"))
        assertNull(parseAddress("0xzz"))
        assertNull(parseAddress(""))
        assertEquals("0x7b2c4d1000", 0x7b2c4d1000uL.hex())
        assertEquals("000000ff", 0xffuL.hexPadded(8))
    }

    @Test
    fun addressColumnWidth() {
        assertEquals(8, addressDigits(0x1000uL))
        assertEquals(10, addressDigits(0x7b2c4d1000uL))
        assertEquals(12, addressDigits(0x7ffc925c4000uL))
        assertEquals(16, addressDigits(ULong.MAX_VALUE))
    }

    @Test
    fun sizes() {
        assertEquals("512 B", formatSize(512uL))
        assertEquals("4 K", formatSize(4096uL))
        assertEquals("1.5 M", formatSize(1572864uL))
        assertEquals("2 G", formatSize(2147483648uL))
    }

    @Test
    fun signalsGoByTheirNames() {
        assertEquals("SIGSEGV", signalName(11))
        assertEquals("SIGUSR1", signalName(10))
        assertEquals("SIGSYS", signalName(31))
        assertEquals("signal 40", signalName(40))
        assertEquals("signal 0", signalName(0))
        // The two the kernel acts on itself and the trap cannot be chosen.
        assertEquals(28, ChoosableSignals.size)
        assertEquals(emptyList<Int>(), ChoosableSignals.filter { it == 5 || it == 9 || it == 19 })
    }

    @Test
    fun expressionsArePartedOnlyWhereTheyAreMeantToBe() {
        assertEquals(listOf("arg0", "str(arg1)"), splitExpressions("arg0, str(arg1)"))
        assertEquals(listOf("u32[x0 + 8]", "x1"), splitExpressions(" u32[x0 + 8] ; x1 ,"))
        // A comma inside a text or brackets parts nothing.
        assertEquals(listOf("str(arg0) == \"a,b\"", "tid"), splitExpressions("str(arg0) == \"a,b\", tid"))
        assertEquals(listOf("str(arg0) == \"a\\\",b\""), splitExpressions("str(arg0) == \"a\\\",b\""))
        assertEquals(emptyList<String>(), splitExpressions("  "))
    }

    @Test
    fun notedNumbersReadTheWayTheyAreMeant() {
        assertEquals("3", notedNumber(3uL))
        assertEquals("65535", notedNumber(0xffffuL))
        assertEquals("0x10000", notedNumber(0x10000uL))
        assertEquals("-1", notedNumber(ULong.MAX_VALUE))
        assertEquals("-22", notedNumber((-22L).toULong()))
        assertEquals("0x7b2c4d1000", notedNumber(0x7b2c4d1000uL))
        assertEquals("1,204", grouped(1204))
    }
}
