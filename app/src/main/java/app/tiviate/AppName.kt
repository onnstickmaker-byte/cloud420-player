package app.tiviate

/** Display brand for the Cloud420 fork. Upstream names remain supported for backup import. */
val APP_NAME: String = "Cloud420"

val APP_NAMES = listOf("Cloud420", "Tiviate", "TVphile", "Couchwave")

/** Brand UI labels, without changing technical package names or upstream attribution. */
fun branded(text: String): String = if (APP_NAME in text) text else text.replace("Tiviate", APP_NAME)
