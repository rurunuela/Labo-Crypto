#!/usr/bin/env swift
// =====================================================================
//  Labo Crypto — M5-2 Lire un certificat   (version script, pour le Terminal)
//  Lancer :   xcrun swift M5-2-lire-un-certificat.swift
//  Même contenu que la page du playground, outils inclus.
// =====================================================================

import Foundation

// =====================================================================
//  Outils partagés par toutes les pages du playground.
//  Tout ce qui est ici doit être « public » pour être visible des pages.
// =====================================================================

public extension Sequence where Element == UInt8 {
    /// Les octets en hexadécimal, sans séparateur : "b14c0f…"
    var hex: String { map { String(format: "%02x", $0) }.joined() }

    /// Les octets en hexadécimal, séparés par des espaces : "b1 4c 0f …"
    var hexEspace: String { map { String(format: "%02x", $0) }.joined(separator: " ") }
}

/// Affiche une valeur en hexadécimal avec sa taille.
public func afficher(_ titre: String, _ octets: Data) {
    print("\(titre) (\(octets.count) octets) : \(octets.hex)")
}

/// Un générateur de nombres « aléatoires » à graine fixe (SplitMix64).
/// À NE JAMAIS UTILISER POUR DE LA CRYPTOGRAPHIE : il redonne toujours
/// la même suite. Il sert à montrer ce qu'est un MAUVAIS hasard,
/// comme  new Random(2026)  en Java.
public struct GenerateurPrevisible: RandomNumberGenerator {
    private var etat: UInt64
    public init(graine: UInt64) { etat = graine }
    public mutating func next() -> UInt64 {
        etat &+= 0x9E37_79B9_7F4A_7C15
        var z = etat
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

import Foundation

// =====================================================================
//  Outils des pages M2-4 (CRC) et M2-5 (effet avalanche).
//  Placés ici pour être compilés : les boucles restent rapides
//  dans le playground.
// =====================================================================

public extension Data {
    /// Construit une donnée à partir de son écriture hexadécimale ("d131dd02…").
    init(hexa: String) {
        var octets: [UInt8] = []
        var index = hexa.startIndex
        while index < hexa.endIndex {
            let suivant = hexa.index(index, offsetBy: 2)
            octets.append(UInt8(hexa[index..<suivant], radix: 16)!)
            index = suivant
        }
        self.init(octets)
    }
}

// ---------------------------------------------------------------------
//  CRC-32 standard (celui d'Ethernet, de PNG, de zlib et de
//  java.util.zip.CRC32) : polynôme réfléchi 0xEDB88320,
//  valeur initiale et XOR final 0xFFFFFFFF.
// ---------------------------------------------------------------------

private let tableCRC: [UInt32] = (0..<256).map { n -> UInt32 in
    var c = UInt32(n)
    for _ in 0..<8 { c = (c & 1) != 0 ? (0xEDB8_8320 ^ (c >> 1)) : (c >> 1) }
    return c
}

/// Le CRC-32 d'une donnée.
public func crc32(_ donnees: Data) -> UInt32 {
    var c: UInt32 = 0xFFFF_FFFF
    for octet in donnees { c = tableCRC[Int((c ^ UInt32(octet)) & 0xFF)] ^ (c >> 8) }
    return c ^ 0xFFFF_FFFF
}

/// Le CRC-32 écrit en hexadécimal, sur 8 caractères.
public func crc32Hex(_ donnees: Data) -> String {
    String(format: "%08x", crc32(donnees))
}

/// Cherche deux messages différents de 8 octets, tirés au hasard,
/// qui ont le même CRC-32 (paradoxe des anniversaires).
/// Renvoie les deux messages et le nombre d'essais.
public func chercherCollisionCRC32() -> (Data, Data, Int) {
    var vus: [UInt32: Data] = [:]
    var essais = 0
    var generateur = SystemRandomNumberGenerator()
    while true {
        essais += 1
        let message = Data((0..<8).map { _ in UInt8.random(in: 0...255, using: &generateur) })
        let c = crc32(message)
        if let autre = vus[c], autre != message { return (autre, message, essais) }
        vus[c] = message
    }
}

// ---------------------------------------------------------------------
//  Bits et grilles, pour l'effet avalanche
// ---------------------------------------------------------------------

/// Les bits d'une donnée, du poids fort au poids faible de chaque octet.
public func bits(_ donnees: Data) -> [Bool] {
    donnees.flatMap { octet in (0..<8).map { (octet >> (7 - $0)) & 1 == 1 } }
}

/// Une grille de 16 bits par ligne : ■ pour 1, · pour 0.
public func grilleBits(_ donnees: Data) -> String {
    grille(bits(donnees), un: "■", zero: "·")
}

/// La grille des bits qui diffèrent entre deux données : ● si le bit a changé.
public func grilleDifferences(_ a: Data, _ b: Data) -> String {
    let difference = zip(bits(a), bits(b)).map { $0 != $1 }
    return grille(difference, un: "●", zero: "·")
}

/// Le nombre de bits qui diffèrent entre deux données de même taille.
public func bitsDifferents(_ a: Data, _ b: Data) -> Int {
    zip(a, b).reduce(0) { $0 + ($1.0 ^ $1.1).nonzeroBitCount }
}

/// Une copie de la donnée avec un seul bit inversé, choisi au hasard.
public func inverserUnBitAuHasard(_ donnees: Data) -> Data {
    var copie = donnees
    let position = Int.random(in: 0..<(donnees.count * 8))
    let index = copie.startIndex + position / 8
    copie[index] ^= UInt8(1 << (7 - position % 8))
    return copie
}

private func grille(_ valeurs: [Bool], un: String, zero: String) -> String {
    stride(from: 0, to: valeurs.count, by: 16).map { debut in
        valeurs[debut..<min(debut + 16, valeurs.count)].map { $0 ? un : zero }.joined(separator: " ")
    }.joined(separator: "\n")
}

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

// ===================================================================== La page
/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)

 # Module 5 · 2 — Lire un certificat
 **La question :** qu'y a-t-il dans un certificat, et sur quoi porte exactement la signature de l'autorité ?

 **Ce que montre cette page :**
 1. le certificat auto-signé Ed25519 « Alice » du kit (312 octets) découpé en ASN.1 : les **trois blocs** ;
 2. la signature vérifiée **à la main** : la clé publique du certificat, la signature (64 derniers octets), le bloc `tbsCertificate` ;
 3. l'empreinte SHA-256 du certificat `localhost` : **la même qu'`openssl x509 -fingerprint -sha256`** ;
 4. le même certificat lu par le framework **Security** d'Apple (`SecCertificate`).

 - Note: Parties 1 à 3 : CryptoKit. Partie 4 : framework Security, Mac seulement. Les certificats sont ceux du kit du TP 5 (`Sources/Module5.swift`).
 */
import CryptoKit
import Foundation
#if canImport(Security)
import Security
#endif

//: ## 1. Un certificat en 312 octets : trois blocs
let derAlice = derDepuisPEM(Kit5.autosigne)
print("Certificat auto-signé d'Alice :", derAlice.count, "octets")
afficherDER(derAlice)

//: ## 2. La signature, vérifiée à la main
let elements = lireDER(derAlice)
let blocs = elements.filter { $0.profondeur == 1 }                // tbsCertificate, algorithme, signature
let tbs = derAlice.subdata(in: blocs[0].offset..<blocs[0].fin)    // le bloc signé, avec son en-tête
let signatureCA = derAlice.suffix(64)                              // les 64 octets de la signature Ed25519
let bitStringCle = elements.first { $0.type == 0x03 && $0.longueur == 33 }!
let clePublique = derAlice.subdata(in: (bitStringCle.offset + 3)..<bitStringCle.fin)   // après 03 21 00
print("\ntbsCertificate :", tbs.count, "octets, commence par", tbs.prefix(8).hexEspace)
afficher("Clé publique (dans le certificat)", clePublique)
afficher("Signature (fin du certificat)", signatureCA)
let cle = try! Curve25519.Signing.PublicKey(rawRepresentation: clePublique)
print("Signature valide ?", cle.isValidSignature(signatureCA, for: tbs))
var tbsModifie = tbs
tbsModifie[tbsModifie.startIndex + 52] = UInt8(ascii: "B")         // « Alice » devient « AlBce » dans l'émetteur
print("Après modification d'un octet ?", cle.isValidSignature(signatureCA, for: tbsModifie))

//: ## 3. L'empreinte du certificat localhost
let derServeur = derDepuisPEM(Kit5.serveur)
let empreinte = Data(SHA256.hash(data: derServeur))
print("\nCertificat localhost :", derServeur.count, "octets")
print("Empreinte SHA-256 :", empreinte.map { String(format: "%02X", $0) }.joined(separator: ":"))
print("Celle d'OpenSSL ?", empreinte.hex == "db86d3d67b5aadc2edd4896a41f78be38114751ac318fe5fe512dd518f20b9a5")

//: ## 4. Le même certificat, lu par le framework Security
#if canImport(Security)
let certificat = SecCertificateCreateWithData(nil, derServeur as CFData)!
print("\nRésumé (SecCertificateCopySubjectSummary) :", SecCertificateCopySubjectSummary(certificat)! as String)
var nomCommun: CFString?
SecCertificateCopyCommonName(certificat, &nomCommun)
print("Nom commun :", nomCommun! as String)
let cleServeur = SecCertificateCopyKey(certificat)!
let attributs = SecKeyCopyAttributes(cleServeur)! as! [String: Any]
print("Clé :", attributs[kSecAttrKeyType as String]! as! String == kSecAttrKeyTypeECSECPrimeRandom as String ? "EC" : "autre",
      attributs[kSecAttrKeySizeInBits as String]!, "bits")
print("SecCertificateCopyData redonne le même DER ?", SecCertificateCopyData(certificat) as Data == derServeur)
if #available(macOS 15.0, iOS 18.0, *) {
    print("Valable jusqu'au :", SecCertificateCopyNotValidAfterDate(certificat)! as Date)
}
#else
print("\n(Partie 4 : framework Security, Mac seulement)")
#endif

/*:
 ## ✅ Résultats attendus et explications
 - **Certificat auto-signé** → **312 octets**. À la profondeur 1 (`d=1`), trois blocs : une `SEQUENCE` de 231 octets (le **tbsCertificate**, offset 4), une `SEQUENCE` de 5 octets (l'algorithme, `Ed25519`, offset 238), un `BIT STRING` de 65 octets (la signature, offset 245). Dans le premier : la version `[0]`, le numéro de série (20 octets), l'algorithme, l'émetteur `Alice`, les dates (`UTCTime`), le sujet `Alice`, la clé (`BIT STRING` de 33 octets, offset 118), les extensions `[3]`. Les mêmes offsets qu'`openssl asn1parse -i` au TP.
 - **tbsCertificate** → **234 octets** (231 + 3 octets d'en-tête). **Signature valide** → `true` ; **après modification d'un octet** → `false`. *Pourquoi :* l'autorité (ici Alice elle-même) signe ce bloc, octet pour octet. Changer un caractère du nom invalide le certificat.
 - **Empreinte** → `DB:86:D3:D6:…:20:B9:A5`, **celle d'OpenSSL** → `true`. L'empreinte est le SHA-256 du DER : la même dans tous les outils.
 - **Security** → résumé `localhost`, nom commun `localhost`, clé EC de 256 bits, même DER → `true`, et la date de fin (1er juin 2027) sur macOS 15 ou plus récent.

 **À retenir :** un certificat = un bloc de données (identité, clé, dates, extensions) + la signature de l'émetteur sur ce bloc. Tout le reste (PEM, `.crt`, `.cer`) n'est qu'emballage.

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
