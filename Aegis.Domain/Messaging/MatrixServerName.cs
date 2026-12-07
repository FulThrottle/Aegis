namespace Aegis.Domain.Messaging;

public readonly record struct MatrixServerName
{
    public MatrixServerName(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException("Matrix server name cannot be empty.", nameof(value));
        }

        Value = value;
    }

    public string Value { get; }

    public override string ToString() => Value;
}
