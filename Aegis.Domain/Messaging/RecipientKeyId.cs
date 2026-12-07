namespace Aegis.Domain.Messaging;

public readonly record struct RecipientKeyId
{
    public RecipientKeyId(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 255)
            throw new ArgumentException("Recipient key identifier must contain between 1 and 255 characters.", nameof(value));
        Value = value;
    }

    public string Value { get; }
    public override string ToString() => Value;
}
