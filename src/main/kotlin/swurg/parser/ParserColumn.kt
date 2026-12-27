package swurg.parser

// Declaration order is the model and CSV order. The table arranges its own view.
internal enum class ParserColumn(
    val title: String,
    val preferredWidth: Int? = null,
) {
    INDEX("#"),
    SCHEME("Scheme"),
    METHOD("Method"),
    SERVER("Server", 180),
    PATH("Path", 250),
    PARAMETERS("Parameters", 170),
    DESCRIPTION("Description", 230),
    ;

    companion object {
        val titles get() = Array(entries.size) { entries[it].title }
    }
}
