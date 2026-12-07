namespace Aegis.Domain.Messaging;

public readonly record struct ElementWebUrl
{
    public ElementWebUrl(Uri value)
    {
        if (!value.IsAbsoluteUri)
        {
            throw new ArgumentException("Element Web URL must be absolute.", nameof(value));
        }

        if (value.Scheme is not ("http" or "https"))
        {
            throw new ArgumentException("Element Web URL must use HTTP or HTTPS.", nameof(value));
        }

        Value = value;
    }

    public Uri Value { get; }

    public override string ToString() => Value.ToString();
}
