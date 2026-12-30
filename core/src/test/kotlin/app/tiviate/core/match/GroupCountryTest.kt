package app.tiviate.core.match

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class GroupCountryTest {
    @Test
    fun theUsualWaysOfWritingIt() {
        assertEquals("UK", GroupCountry.of("UK | SPORTS"))
        assertEquals("UK", GroupCountry.of("uk: News"))
        assertEquals("DE", GroupCountry.of("|DE| Nachrichten"))
        assertEquals("FR", GroupCountry.of("[FR] Cinéma"))
        assertEquals("USA", GroupCountry.of("USA - Movies"))
        assertEquals("PL", GroupCountry.of("(PL) Sport"))
    }

    @Test
    fun norwayAndStyledLetters() {
        assertEquals("NO", GroupCountry.of("NO| NORWAY ᵛᴵᴾ"))
        assertEquals("NO", GroupCountry.of("NO: NRK1"))
        assertEquals("NO", GroupCountry.of("ᴺᴼ| ULTRA RAW DOLBY AUDIO"))
        assertEquals("UK", GroupCountry.of("ＵＫ | News"))
        assertEquals("EN", GroupCountry.of("EN - NEW RELEASE"))
    }

    @Test
    fun groupsWithoutOneStayOut() {
        assertNull(GroupCountry.of("Sports"))
        assertNull(GroupCountry.of("4K Movies"))
        assertNull(GroupCountry.of("VIP | Events"))
        assertNull(GroupCountry.of("HD"))
    }

    @Test
    fun unitedStatesAliasesShareOneChoice() {
        assertEquals("USA", GroupCountry.of("US | Live TV"))
        assertEquals("USA", GroupCountry.of("[USA] Movies"))
        assertEquals("USA", GroupCountry.of("United States - Series"))
        assertEquals("USA", GroupCountry.of("United States of America: News"))
        assertNull(GroupCountry.of("United Statesman"))
        assertEquals("CA", GroupCountry.of("CA | Sports"))
    }
}
