package dev.lumen.cli

/** Yes/no question. Refuses to guess when nobody is at the keyboard. */
internal fun confirm(question: String, assumeYes: Boolean): Boolean {
    val suffix = Ui.dim("[y/N]")
    print("  ${Ui.amber("?")} $question $suffix ")
    System.out.flush()
    return readConfirmation(question, assumeYes)
}

/** Reads a yes/no answer without printing the question. */
internal fun readConfirmation(
    question: String,
    assumeYes: Boolean,
    defaultYes: Boolean = false,
): Boolean {
    if (assumeYes) return true
    if (System.console() == null) {
        throw CliError("需要你确认：$question", "在交互式终端里运行，或加 --yes 表示同意。")
    }
    val answer = readlnOrNull()?.trim()?.lowercase()
    if (answer.isNullOrEmpty()) return defaultYes
    return answer == "y" || answer == "yes"
}

internal fun canPrompt(): Boolean = System.console() != null

internal fun maskSerial(serial: String): String =
    if (serial.length <= 4) "****" else "****${serial.takeLast(4)}"
