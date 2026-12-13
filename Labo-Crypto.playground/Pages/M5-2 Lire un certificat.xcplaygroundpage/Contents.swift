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
