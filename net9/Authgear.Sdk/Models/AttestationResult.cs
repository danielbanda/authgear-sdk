namespace Authgear.Sdk.Models;

public sealed class AttestationResult
{
    public string Alg { get; set; } = "ES256";
    public string Kid { get; set; } = string.Empty;
    public byte[] Signature { get; set; } = [];
    public string PublicKeyJwk { get; set; } = string.Empty;
    public string EvidenceJson { get; set; } = "{}";
    public string Platform { get; set; } = string.Empty;
}
