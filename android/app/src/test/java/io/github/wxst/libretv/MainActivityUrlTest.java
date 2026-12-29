package io.github.wxst.libretv;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class MainActivityUrlTest {

    @Test
    public void normalizeSiteUrl_basicAndUppercase() {
        assertEquals("https://tv.example.com/", MainActivity.normalizeSiteUrl("tv.example.com"));
        assertEquals("https://tv.example.com/", MainActivity.normalizeSiteUrl("  HTTPS://TV.EXAMPLE.COM  "));
        assertEquals("http://tv.example.com/", MainActivity.normalizeSiteUrl("HTTP://Tv.Example.Com"));
    }

    @Test
    public void normalizeSiteUrl_ports() {
        assertEquals("http://tv.example.com/", MainActivity.normalizeSiteUrl("http://tv.example.com:80"));
        assertEquals("https://tv.example.com/", MainActivity.normalizeSiteUrl("https://tv.example.com:443"));
        assertEquals("https://tv.example.com:8443/", MainActivity.normalizeSiteUrl("https://tv.example.com:8443"));
        assertEquals("http://tv.example.com:8080/", MainActivity.normalizeSiteUrl("http://tv.example.com:8080"));
        assertEquals("https://tv.example.com:8080/app/", MainActivity.normalizeSiteUrl("tv.example.com:8080/app"));
    }

    @Test
    public void normalizeSiteUrl_subpathsAndTrailingSlashes() {
        assertEquals("https://tv.example.com/libretv/", MainActivity.normalizeSiteUrl("https://tv.example.com/libretv"));
        assertEquals("https://tv.example.com/libretv/", MainActivity.normalizeSiteUrl("https://tv.example.com/libretv/"));
        assertEquals("https://tv.example.com/a/b/", MainActivity.normalizeSiteUrl("https://tv.example.com/a/b///"));
        assertEquals("http://localhost:8080/", MainActivity.normalizeSiteUrl("http://localhost:8080"));
    }

    @Test
    public void normalizeSiteUrl_invalidInputs() {
        assertNull(MainActivity.normalizeSiteUrl(null));
        assertNull(MainActivity.normalizeSiteUrl(""));
        assertNull(MainActivity.normalizeSiteUrl("   "));
        assertNull(MainActivity.normalizeSiteUrl("has space.com"));
        assertNull(MainActivity.normalizeSiteUrl("notahost"));
        assertNull(MainActivity.normalizeSiteUrl("ftp://tv.example.com"));
        assertNull(MainActivity.normalizeSiteUrl("javascript:alert(1)"));
        assertNull(MainActivity.normalizeSiteUrl("https://tv.example.com:99999"));
        assertNull(MainActivity.normalizeSiteUrl("https://tv.example.com:abc"));
    }

    @Test
    public void isSameSite_schemeHostAndEffectivePort() {
        assertTrue(MainActivity.isSameSite("https://tv.example.com/", "https://tv.example.com/player.html?id=1"));
        assertTrue(MainActivity.isSameSite("https://tv.example.com/", "HTTPS://TV.EXAMPLE.COM:443/watch"));
        assertTrue(MainActivity.isSameSite("http://tv.example.com/", "http://tv.example.com:80/index.html"));
        assertTrue(MainActivity.isSameSite("https://tv.example.com:8443/", "https://tv.example.com:8443/a/b"));

        assertFalse(MainActivity.isSameSite("https://tv.example.com/", "http://tv.example.com/"));
        assertFalse(MainActivity.isSameSite("https://tv.example.com/", "https://other.example.com/"));
        assertFalse(MainActivity.isSameSite("https://tv.example.com/", "https://tv.example.com:8443/"));
        assertFalse(MainActivity.isSameSite("http://tv.example.com:80/", "http://tv.example.com:443/"));
        assertFalse(MainActivity.isSameSite("https://tv.example.com/", "mailto:test@example.com"));
        assertFalse(MainActivity.isSameSite(null, "https://tv.example.com/"));
        assertFalse(MainActivity.isSameSite("https://tv.example.com/", null));
        assertFalse(MainActivity.isSameSite("https://tv.example.com/", "not a valid uri"));
    }
}
