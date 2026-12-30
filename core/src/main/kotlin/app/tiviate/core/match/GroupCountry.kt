package app.tiviate.core.match

/** The country prefix in a playlist group, for the free Choose countries feature. */
object GroupCountry {
    private val PREFIX = Regex("""^\s*([A-Za-z]{2,3})\s*(?:[:|]|\s-\s)""")
    private val BRACKETED = Regex("""^\s*[|\[(]\s*([A-Za-z]{2,4})\s*[|\])]""")
    private val FULL_US = Regex("""^\s*(?:United States(?: of America)?)\s*(?:[:|]|\s-\s|$)""", RegexOption.IGNORE_CASE)
    private val NOT_COUNTRIES = setOf("HD", "SD", "TV", "FM", "OK", "MY", "ON")
    private val THREE = setOf(
        "USA", "UAE", "KSA", "ARB", "ARA", "LAT", "POR", "ESP", "GER", "FRA", "ITA", "NED", "BEL", "SUI", "AUT", "POL",
        "TUR", "GRE", "IND", "PAK", "CAN", "AUS", "BRA", "MEX", "ARG", "RUS", "UKR", "ROM", "ROU", "SWE", "NOR", "DEN",
        "FIN", "IRL", "ISR", "IRN", "JPN", "KOR", "CHN", "AFR", "CZE", "SVK", "HUN", "BUL", "SRB", "CRO", "ALB", "EXYU",
    )

    fun of(group: String): String? {
        val name = java.text.Normalizer.normalize(group, java.text.Normalizer.Form.NFKC)
        if (FULL_US.containsMatchIn(name)) return "USA"
        val code = (PREFIX.find(name) ?: BRACKETED.find(name))?.groupValues?.get(1)?.uppercase() ?: return null
        // Keep US and USA under the same country choice across live TV, movies and series.
        return when {
            code == "US" -> "USA"
            code.length == 2 -> code.takeIf { it !in NOT_COUNTRIES }
            else -> code.takeIf { it in THREE }
        }
    }
}
