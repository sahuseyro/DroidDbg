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
}
