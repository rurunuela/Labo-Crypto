import Foundation

// =====================================================================
//  Outils des pages du module 5 (certificats et ASN.1).
//  - un lecteur ASN.1 / DER minimal, qui affiche les blocs TLV
//    (type, longueur, valeur) comme  openssl asn1parse -i ;
//  - la lecture du PEM ;
//  - les certificats du kit du TP 5 (dossier kit-tp5/reference).
// =====================================================================

/// Un élément ASN.1 lu dans un DER : où il commence, son type, sa longueur.
public struct ElementDER {
    public let offset: Int          // position du premier octet (le type)
    public let profondeur: Int
    public let type: UInt8
    public let longueurEntete: Int  // type + octets de longueur
    public let longueur: Int        // longueur de la valeur
    public var constructeur: Bool { type & 0x20 != 0 }
    public var fin: Int { offset + longueurEntete + longueur }
}

/// Le nom des types ASN.1 rencontrés dans les clés et les certificats.
public func nomType(_ t: UInt8) -> String {
    switch t {
    case 0x01: return "BOOLEAN"
    case 0x02: return "INTEGER"
    case 0x03: return "BIT STRING"
    case 0x04: return "OCTET STRING"
    case 0x05: return "NULL"
    case 0x06: return "OBJECT IDENTIFIER"
    case 0x0c: return "UTF8String"
    case 0x13: return "PrintableString"
    case 0x17: return "UTCTime"
    case 0x18: return "GeneralizedTime"
    case 0x30: return "SEQUENCE"
    case 0x31: return "SET"
    default:
        if t & 0xc0 == 0x80 { return "[\(t & 0x1f)]" }   // étiquette de contexte : [0] version, [3] extensions
        return String(format: "type %02x", t)
    }
}

/// Quelques identifiants d'objets (OID) courants, pour les reconnaître.
public let nomsOID: [String: String] = [
    "1.3.101.110": "X25519", "1.3.101.112": "Ed25519",
    "1.2.840.10045.2.1": "id-ecPublicKey", "1.2.840.10045.3.1.7": "P-256 (prime256v1)",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256", "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "2.5.4.3": "commonName", "2.5.4.10": "organizationName",
    "2.5.29.14": "subjectKeyIdentifier", "2.5.29.15": "keyUsage", "2.5.29.17": "subjectAltName",
    "2.5.29.19": "basicConstraints", "2.5.29.35": "authorityKeyIdentifier", "2.5.29.37": "extKeyUsage",
    "1.3.6.1.5.5.7.3.1": "serverAuth",
]

/// Décode un OID : premier octet = 40 × a + b, puis des nombres en base 128.
public func decoderOID(_ octets: Data) -> String {
    let o = [UInt8](octets)
    guard let premier = o.first else { return "" }
    var parties = [Int(premier) / 40, Int(premier) % 40]
    var valeur = 0
    for b in o.dropFirst() {
        valeur = valeur << 7 | Int(b & 0x7f)
        if b & 0x80 == 0 { parties.append(valeur); valeur = 0 }
    }
    return parties.map(String.init).joined(separator: ".")
}

/// Lit tous les éléments TLV d'un DER, en descendant dans les structures (SEQUENCE, SET, [n]).
public func lireDER(_ der: Data) -> [ElementDER] {
    let o = [UInt8](der)
    var resultat: [ElementDER] = []
    func lire(_ debut: Int, _ fin: Int, _ profondeur: Int) {
        var i = debut
        while i < fin, i + 1 < o.count {
            let type = o[i]
            var longueur = Int(o[i + 1])
            var entete = 2
            if longueur & 0x80 != 0 {                     // forme longue : 0x81 = 1 octet de longueur, 0x82 = 2…
                let n = longueur & 0x7f
                longueur = 0
                for k in 0..<n { longueur = longueur << 8 | Int(o[i + 2 + k]) }
                entete += n
            }
            let e = ElementDER(offset: i, profondeur: profondeur, type: type, longueurEntete: entete, longueur: longueur)
            resultat.append(e)
            if e.constructeur { lire(i + entete, e.fin, profondeur + 1) }
            i = e.fin
        }
    }
    lire(0, o.count, 0)
    return resultat
}

/// Affiche l'arbre ASN.1, à la manière de  openssl asn1parse -i.
/// `apercu` : nombre d'octets de valeur affichés en hexadécimal pour les éléments simples.
public func afficherDER(_ der: Data, apercu: Int = 12) {
    let o = [UInt8](der)
    for e in lireDER(der) {
        let decalage = String(repeating: "  ", count: e.profondeur)
        var ligne = String(format: "%4d: d=%d hl=%d l=%4d  ", e.offset, e.profondeur, e.longueurEntete, e.longueur)
        ligne += decalage + nomType(e.type)
        if !e.constructeur {
            let valeur = Data(o[(e.offset + e.longueurEntete)..<e.fin])
            switch e.type {
            case 0x06:
                let oid = decoderOID(valeur)
                ligne += "  " + oid + (nomsOID[oid].map { " = " + $0 } ?? "")
            case 0x0c, 0x13, 0x17, 0x18:
                ligne += "  " + String(decoding: valeur, as: UTF8.self)
            case 0x01:
                ligne += "  " + (valeur.first == 0 ? "FALSE" : "TRUE")
            default:
                ligne += "  " + valeur.prefix(apercu).hex + (valeur.count > apercu ? "…" : "")
            }
        }
        print(ligne)
    }
}

/// Retire les lignes « -----BEGIN/END …----- » d'un PEM et décode le Base64 : on obtient le DER.
public func derDepuisPEM(_ pem: String) -> Data {
    let base64 = pem.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
    return Data(base64Encoded: base64)!
}

/// Les certificats du kit du TP 5 (kit-tp5/reference), en PEM.
public enum Kit5 {
    /// AC racine « Labo Racine » (P-256, 10 ans)
    public static let racine = """
-----BEGIN CERTIFICATE-----
MIIBmzCCAUKgAwIBAgIURgr1O+OPPZCvHp0rsJKC6Vi4SxMwCgYIKoZIzj0EAwIw
LDEUMBIGA1UEAwwLTGFibyBSYWNpbmUxFDASBgNVBAoMC0xhYm8gQ3J5cHRvMB4X
DTI2MTExMzIwNTEzM1oXDTM2MTExMDIwNTEzM1owLDEUMBIGA1UEAwwLTGFibyBS
YWNpbmUxFDASBgNVBAoMC0xhYm8gQ3J5cHRvMFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAEFJq9O6bONalThZmUY1bri+A5opovrEgdOQZGdKra3PDJ4bndutQvQXj3
+fAYi+4vsLus9cVPSyYsU0G0IemS2qNCMEAwDwYDVR0TAQH/BAUwAwEB/zAOBgNV
HQ8BAf8EBAMCAQYwHQYDVR0OBBYEFNNAJXDk8guX/TI5FMYw08Nry2kUMAoGCCqG
SM49BAMCA0cAMEQCIFIbituKAE851h1CoJv1wm8VCQiaCj6Hmm6xxaNHkPg1AiBm
oZwobPI//lz3jj+D2vOqGXKWsyc4HBtP1QaTprXwyQ==
-----END CERTIFICATE-----
"""
    /// AC intermédiaire « Labo Intermediaire » (5 ans)
    public static let intermediaire = """
-----BEGIN CERTIFICATE-----
MIIBxzCCAW2gAwIBAgIUE3z5iWvWH7YfJlGkCpr0M1t7Fc0wCgYIKoZIzj0EAwIw
LDEUMBIGA1UEAwwLTGFibyBSYWNpbmUxFDASBgNVBAoMC0xhYm8gQ3J5cHRvMB4X
DTI2MTExMzIwNTEzM1oXDTMxMTExMjIwNTEzM1owMzEbMBkGA1UEAwwSTGFibyBJ
bnRlcm1lZGlhaXJlMRQwEgYDVQQKDAtMYWJvIENyeXB0bzBZMBMGByqGSM49AgEG
CCqGSM49AwEHA0IABOIQ20h5oEg4VLtX9BtjlfI4CQQRhq2ehc0fhhHvjyYWjGU/
HLRmc+pUzSYAundvBuVpMTVxUQ7WsIf36uXOas6jZjBkMBIGA1UdEwEB/wQIMAYB
Af8CAQAwDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBQ9RrJAPqVKV8sTwqycWNzz
ks23/zAfBgNVHSMEGDAWgBTTQCVw5PILl/0yORTGMNPDa8tpFDAKBggqhkjOPQQD
AgNIADBFAiACiOM7f0jQ0ooKVado80QYiySA28bF5OWmmaLSHcxiNgIhALtBOypl
AaldhFr17E7LsC18hHxz2d1IJAV3hmlp8P+9
-----END CERTIFICATE-----
"""
    /// Certificat « localhost » (SAN localhost et 127.0.0.1), valable jusqu'au 1er juin 2027
    public static let serveur = """
-----BEGIN CERTIFICATE-----
MIIB3DCCAYKgAwIBAgIUVdm5kM4VTlhWiLj3nBmefRAdI5MwCgYIKoZIzj0EAwIw
MzEbMBkGA1UEAwwSTGFibyBJbnRlcm1lZGlhaXJlMRQwEgYDVQQKDAtMYWJvIENy
eXB0bzAeFw0yNjExMTMyMDUxMzNaFw0yNzA2MDEyMDUxMzNaMBQxEjAQBgNVBAMM
CWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABPjFDohfCNSZiTxt
2wM1xb+9xxivx0hpqJnoO1FLcUhNUXx8lkITbaQtUtjGdcocWnA+owAW+j+pYALg
o6vNraajgZIwgY8wDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0l
BAwwCgYIKwYBBQUHAwEwGgYDVR0RBBMwEYIJbG9jYWxob3N0hwR/AAABMB0GA1Ud
DgQWBBSvuZuEUaYSMRXREb9UcuDaPFcDiTAfBgNVHSMEGDAWgBQ9RrJAPqVKV8sT
wqycWNzzks23/zAKBggqhkjOPQQDAgNIADBFAiEAvjQ8Z7Yg/WoMkV/ClPGbYc5d
Z0bPmpTDFZXSChDwZBkCIAbTl6c7TMkqI570XmFRnrJiCBn6UV2PwptAZIexNWSP
-----END CERTIFICATE-----
"""
    /// Certificat « ancien.localhost », numéro de série 1000 (révoqué au TP)
    public static let compromis = """
-----BEGIN CERTIFICATE-----
MIIB0jCCAXigAwIBAgICEAAwCgYIKoZIzj0EAwIwMzEbMBkGA1UEAwwSTGFibyBJ
bnRlcm1lZGlhaXJlMRQwEgYDVQQKDAtMYWJvIENyeXB0bzAeFw0yNjExMTMyMDUy
NTlaFw0yNzA2MDEyMDUyNTlaMBsxGTAXBgNVBAMMEGFuY2llbi5sb2NhbGhvc3Qw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATz/r+o4S4LmTDDnEzPLFJvjoJKs6ay
3WT6xY55bMk8poEk/2rldmmMPuqFngmF7bfHs5cFgaV552MCjnl9Ql67o4GTMIGQ
MAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUF
BwMBMBsGA1UdEQQUMBKCEGFuY2llbi5sb2NhbGhvc3QwHQYDVR0OBBYEFGo2x4Tr
8esuFqcvDVVfhDJP2jQ7MB8GA1UdIwQYMBaAFD1GskA+pUpXyxPCrJxY3POSzbf/
MAoGCCqGSM49BAMCA0gAMEUCIDz5PwWH2HPeGiFZTtPA5gIYDQpZXpj75NTJtP3p
MVkTAiEArxp6jeXggAp1u78vQyEM3XefbrAfQZXskttbxx9/b1A=
-----END CERTIFICATE-----
"""
    /// Certificat auto-signé Ed25519 « Alice » (312 octets en DER)
    public static let autosigne = """
-----BEGIN CERTIFICATE-----
MIIBNDCB56ADAgECAhRA0uBkjPNMCNG5jYgrgAfX+rqCazAFBgMrZXAwEDEOMAwG
A1UEAwwFQWxpY2UwHhcNMjYxMTEzMjA1MTI0WhcNMjYxMjEzMjA1MTI0WjAQMQ4w
DAYDVQQDDAVBbGljZTAqMAUGAytlcAMhAF0LlAI+sKKWL1fEDBJF93KG8YuREbSV
QZAQ1KHKODDlo1MwUTAdBgNVHQ4EFgQUNhvHGYnUe3OmMw9NvyByl1+TJYQwHwYD
VR0jBBgwFoAUNhvHGYnUe3OmMw9NvyByl1+TJYQwDwYDVR0TAQH/BAUwAwEB/zAF
BgMrZXADQQCphRiItrIV738cdQgW9omrjIraRLmAubc9XkZ9XJrOlhIsU6/NrVRU
DzVl4LepcM5Mbg0g/n3uaKB83Wr50zoM
-----END CERTIFICATE-----
"""

    /// La clé publique X25519 d'Alice de la RFC 7748 (§ 6.1), les 32 octets bruts.
    public static let aliceX25519 = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
}
