namespace Aegis.Domain.Documents;

public readonly record struct DocumentContentType
{
    public DocumentContentType(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException("Document content type cannot be empty.", nameof(value));
        }

        Value = value;
    }

    public string Value { get; }

    public static DocumentContentType Pdf { get; } = new("application/pdf");

    public static DocumentContentType PlainText { get; } = new("text/plain");

    public static DocumentContentType Docx { get; } =
        new("application/vnd.openxmlformats-officedocument.wordprocessingml.document");

    public static DocumentContentType Xlsx { get; } =
        new("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet");

    public static DocumentContentType Unknown { get; } = new("application/octet-stream");

    public override string ToString() => Value;
}
