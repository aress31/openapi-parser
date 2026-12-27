package swurg.parser

// Declaration order is shared by the table and CSV export.
internal enum class ParserColumn(
    val title: String,
    val preferredWidth: Int? = null,
) {
    INDEX("#"),
    METHOD("Method"),
    HOST("Host", 210),
    PATH("Path", 250),
    CONTENT_TYPE("Content Type", 220),
    PARAMETERS("Parameters", 170),
    DESCRIPTION("Description", 230),
}
