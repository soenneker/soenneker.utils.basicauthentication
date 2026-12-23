using System;
using System.Buffers;
using System.Text;

namespace Soenneker.Utils.BasicAuthentication;

/// <summary>
/// HTTP Basic authentication header construction
/// </summary>
public static class BasicAuthenticationUtil
{
    /// <summary>Creates a UTF-8 Basic authorization header value. Omit the password for a key-only credential.</summary>
    public static string CreateBasicHeader(string user, string password = "")
    {
        const string prefix = "Basic ";
        int count = checked(Encoding.UTF8.GetByteCount(user) + 1 + Encoding.UTF8.GetByteCount(password));
        int length = checked(prefix.Length + (count + 2) / 3 * 4);
        return string.Create(length, (user, password, count), static (destination, state) =>
        {
            prefix.AsSpan().CopyTo(destination);
            byte[]? rented = null;
            Span<byte> bytes = state.count <= 256
                ? stackalloc byte[state.count]
                : (rented = ArrayPool<byte>.Shared.Rent(state.count)).AsSpan(0, state.count);
            try
            {
                int offset = Encoding.UTF8.GetBytes(state.user, bytes);
                bytes[offset++] = (byte)':';
                Encoding.UTF8.GetBytes(state.password, bytes[offset..]);
                Convert.TryToBase64Chars(bytes, destination[prefix.Length..], out _);
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes);
                if (rented is not null)
                    ArrayPool<byte>.Shared.Return(rented);
            }
        });
    }
}
