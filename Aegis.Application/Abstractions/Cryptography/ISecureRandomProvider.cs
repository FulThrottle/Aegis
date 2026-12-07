namespace Aegis.Application.Abstractions.Cryptography;

public interface ISecureRandomProvider
{
    byte[] GetBytes(int length);
}
