namespace Aegis.Domain.Messaging;

public readonly record struct RecipientId
{
    public RecipientId(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 255)
            throw new ArgumentException("Recipient identifier must contain between 1 and 255 characters.", nameof(value));
        Value = value;
    }

    public string Value { get; }
    public override string ToString() => Value;
}
