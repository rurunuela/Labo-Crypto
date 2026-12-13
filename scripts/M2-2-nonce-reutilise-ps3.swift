#!/usr/bin/env swift
// =====================================================================
//  Labo Crypto — M2-2 Nonce reutilise PS3   (version script, pour le Terminal)
//  Lancer :   xcrun swift M2-2-nonce-reutilise-ps3.swift
//  Même contenu que la page du playground, outils inclus.
// =====================================================================

import Foundation
import CryptoKit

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

// =====================================================================
//  Outils de la page M2-2 « Le nonce réutilisé (PS3) ».
//
//  CryptoKit ne permet pas de choisir le nonce k d'une signature ECDSA
//  (et c'est très bien ainsi). Pour rejouer l'erreur de Sony, on refait
//  donc à la main la toute petite partie du calcul qui concerne les
//  nombres. Tout le travail sur la courbe P-256 reste fait par CryptoKit.
//
//  Aucune de ces fonctions ne doit servir en dehors de la démo.
// =====================================================================

// ---------------------------------------------------------------------
//  1. Arithmétique sur des nombres de 256 bits, modulo n
//     (n = l'ordre de la courbe P-256). Nombres stockés en mots de
//     32 bits, du poids faible au poids fort.
// ---------------------------------------------------------------------

typealias Mots = [UInt32]

/// L'ordre de la courbe P-256 (nombre de points du groupe).
let ordreN: Mots = depuisOctets(Data([
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
]))

/// 32 octets (gros-boutiste) → nombre de 8 mots.
func depuisOctets(_ octets: Data) -> Mots {
    let o = [UInt8](octets)
    precondition(o.count == 32)
    var m = Mots(repeating: 0, count: 8)
    for i in 0..<8 {
        let d = 28 - 4 * i
        m[i] = UInt32(o[d]) << 24 | UInt32(o[d + 1]) << 16 | UInt32(o[d + 2]) << 8 | UInt32(o[d + 3])
    }
    return m
}

/// Nombre de 8 mots → 32 octets (gros-boutiste).
func versOctets(_ m: Mots) -> Data {
    var o = [UInt8]()
    for i in stride(from: 7, through: 0, by: -1) {
        o += [UInt8(m[i] >> 24), UInt8(m[i] >> 16 & 0xFF), UInt8(m[i] >> 8 & 0xFF), UInt8(m[i] & 0xFF)]
    }
    return Data(o)
}

/// a >= b ? (même nombre de mots)
func plusGrandOuEgal(_ a: Mots, _ b: Mots) -> Bool {
    for i in stride(from: a.count - 1, through: 0, by: -1) where a[i] != b[i] {
        return a[i] > b[i]
    }
    return true
}

/// a - b, en supposant a >= b (même nombre de mots).
func soustraire(_ a: Mots, _ b: Mots) -> Mots {
    var r = a
    var retenue: Int64 = 0
    for i in 0..<a.count {
        let d = Int64(a[i]) - Int64(b[i]) - retenue
        r[i] = UInt32(truncatingIfNeeded: d)
        retenue = d < 0 ? 1 : 0
    }
    return r
}

/// x mod n, pour un x de longueur quelconque (division bit à bit).
func reduire(_ x: Mots) -> Mots {
    var r = Mots(repeating: 0, count: 9)
    let n9 = ordreN + [0]
    for i in stride(from: x.count * 32 - 1, through: 0, by: -1) {
        // r = 2r + bit
        var retenue: UInt32 = (x[i / 32] >> UInt32(i % 32)) & 1
        for j in 0..<9 {
            let nouveau = r[j] << 1 | retenue
            retenue = r[j] >> 31
            r[j] = nouveau
        }
        if plusGrandOuEgal(r, n9) { r = soustraire(r, n9) }
    }
    return Array(r[0..<8])
}

func ajouterMod(_ a: Mots, _ b: Mots) -> Mots {
    var r = Mots(repeating: 0, count: 9)
    var retenue: UInt64 = 0
    for i in 0..<8 {
        let s = UInt64(a[i]) + UInt64(b[i]) + retenue
        r[i] = UInt32(s & 0xFFFF_FFFF)
        retenue = s >> 32
    }
    r[8] = UInt32(retenue)
    return reduire(r)
}

func soustraireMod(_ a: Mots, _ b: Mots) -> Mots {
    // Si a < b : a - b ≡ a + (n - b)  (mod n)
    plusGrandOuEgal(a, b) ? soustraire(a, b) : ajouterMod(a, soustraire(ordreN, b))
}

func multiplierMod(_ a: Mots, _ b: Mots) -> Mots {
    var p = [UInt64](repeating: 0, count: 17)
    for i in 0..<8 {
        var retenue: UInt64 = 0
        for j in 0..<8 {
            let t = UInt64(a[i]) * UInt64(b[j]) + p[i + j] + retenue
            p[i + j] = t & 0xFFFF_FFFF
            retenue = t >> 32
        }
        p[i + 8] += retenue
    }
    return reduire(p[0..<16].map { UInt32($0 & 0xFFFF_FFFF) })
}

/// Inverse modulo n (n est premier : a^(n-2) mod n).
func inverserMod(_ a: Mots) -> Mots {
    let exposant = soustraire(ordreN, [2, 0, 0, 0, 0, 0, 0, 0])
    var resultat: Mots = [1, 0, 0, 0, 0, 0, 0, 0]
    var base = a
    for i in 0..<256 {
        if (exposant[i / 32] >> UInt32(i % 32)) & 1 == 1 { resultat = multiplierMod(resultat, base) }
        base = multiplierMod(base, base)
    }
    return resultat
}

/// L'empreinte SHA-256 d'un message, vue comme un nombre modulo n.
func empreinteNombre(_ message: Data) -> Mots {
    reduire(depuisOctets(Data(SHA256.hash(data: message))) + [0])
}

// ---------------------------------------------------------------------
//  2. Les deux fonctions utilisées par la page
// ---------------------------------------------------------------------

/// Signe en ECDSA P-256 avec un nonce k CHOISI, comme le faisait Sony.
/// r = abscisse du point k·G : c'est CryptoKit qui calcule k·G, en
/// traitant k comme une clé privée et en lisant la clé publique associée.
public func signerAvecNonceFixe(_ message: Data,
                                cle: P256.Signing.PrivateKey,
                                nonce: Data) -> P256.Signing.ECDSASignature {
    let pointKG = try! P256.Signing.PrivateKey(rawRepresentation: nonce).publicKey.rawRepresentation
    let r = reduire(depuisOctets(pointKG.prefix(32)) + [0])
    let d = depuisOctets(cle.rawRepresentation)
    let k = depuisOctets(nonce)
    // s = k⁻¹ · (empreinte + r·d)  mod n
    let s = multiplierMod(inverserMod(k), ajouterMod(empreinteNombre(message), multiplierMod(r, d)))
    return try! P256.Signing.ECDSASignature(rawRepresentation: versOctets(r) + versOctets(s))
}

/// L'attaque : à partir de deux messages signés avec le même nonce,
/// retrouve la clé privée. N'utilise QUE des informations publiques.
public func retrouverClePrivee(message1: Data, signature1: P256.Signing.ECDSASignature,
                               message2: Data, signature2: P256.Signing.ECDSASignature) -> P256.Signing.PrivateKey? {
    let sig1 = signature1.rawRepresentation, sig2 = signature2.rawRepresentation
    let r = depuisOctets(sig1.prefix(32))
    guard sig1.prefix(32) == sig2.prefix(32) else { return nil }   // nonces différents : rien à faire
    let s1 = depuisOctets(sig1.suffix(32)), s2 = depuisOctets(sig2.suffix(32))
    let z1 = empreinteNombre(message1), z2 = empreinteNombre(message2)
    // k = (z1 - z2) / (s1 - s2)    puis    d = (s1·k - z1) / r      (mod n)
    let k = multiplierMod(soustraireMod(z1, z2), inverserMod(soustraireMod(s1, s2)))
    let d = multiplierMod(soustraireMod(multiplierMod(s1, k), z1), inverserMod(r))
    return try? P256.Signing.PrivateKey(rawRepresentation: versOctets(d))
}

/// La partie r d'une signature ECDSA (les 32 premiers octets de la forme brute).
public func partieR(_ signature: P256.Signing.ECDSASignature) -> Data {
    signature.rawRepresentation.prefix(32)
}

// =====================================================================
//  Contenu de la page
// =====================================================================
/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)

 # Module 2 · 2 — Le nonce réutilisé : l'erreur de la PS3
 **L'histoire :** pour empêcher les jeux pirates, la PlayStation 3 n'acceptait que les programmes **signés par Sony** en ECDSA. Fin décembre 2010, au Chaos Communication Congress de Berlin, le groupe fail0verflow montre que Sony utilisait **toujours le même nonce** (le nombre k à usage unique de chaque signature) : on peut donc retrouver **la clé privée de Sony** à partir de deux programmes signés. Le 3 janvier 2011, George Hotz la publie. N'importe qui peut alors signer n'importe quoi « au nom de Sony », et la clé publique, gravée dans les consoles, ne peut pas être changée.

 **Ce que montre cette page :** la même erreur, rejouée sur la courbe P-256. Le principe est le même quelle que soit la courbe.

 - Important: On ne montre **aucune formule**. Le calcul de l'attaque tient en deux lignes, dans `Sources/PS3.swift`, pour les curieux. Ce qui compte, c'est le constat : **un nonce réutilisé livre la clé privée**.

 ## Le scénario
 1. Le fabricant signe deux jeux **avec le même nonce**.
 2. L'attaquant ne dispose que d'informations **publiques** : les deux jeux, leurs deux signatures et la clé publique de la console.
 3. Il retrouve la clé privée, puis signe un **jeu pirate** que la console accepte.
 */
import CryptoKit
import Foundation

//: ## 1. La clé du fabricant, gardée secrète
let cleFabricant = P256.Signing.PrivateKey()
let clePubliqueConsole = cleFabricant.publicKey      // gravée dans chaque console
afficher("Clé publique de la console", clePubliqueConsole.rawRepresentation)

//: ## 2. L'erreur : deux jeux signés avec le MÊME nonce
let nonceFixe = Data(SHA256.hash(data: Data("nonce fixe".utf8)))   // toujours le même : c'est l'erreur
let jeu1 = Data("Jeu officiel n°1".utf8)
let jeu2 = Data("Jeu officiel n°2".utf8)
let signature1 = signerAvecNonceFixe(jeu1, cle: cleFabricant, nonce: nonceFixe)
let signature2 = signerAvecNonceFixe(jeu2, cle: cleFabricant, nonce: nonceFixe)

afficher("Signature du jeu 1", signature1.rawRepresentation)
afficher("Signature du jeu 2", signature2.rawRepresentation)
let valide1 = clePubliqueConsole.isValidSignature(signature1, for: jeu1)
let valide2 = clePubliqueConsole.isValidSignature(signature2, for: jeu2)
print("Les deux signatures sont valides ?", valide1 && valide2)

//: Regardez les **32 premiers octets** des deux signatures (la partie r) : ils sont **identiques**. C'est l'indice que l'attaquant cherche.
print("Même partie r dans les deux signatures ?", partieR(signature1) == partieR(signature2))

//: ## 3. L'attaque, avec des informations publiques seulement, puis le jeu pirate
let resultatAttaque = retrouverClePrivee(message1: jeu1, signature1: signature1, message2: jeu2, signature2: signature2)
if let cleRetrouvee = resultatAttaque {
    afficher("Clé privée retrouvée", cleRetrouvee.rawRepresentation)
    print("C'est bien la clé du fabricant ?", cleRetrouvee.rawRepresentation == cleFabricant.rawRepresentation)

    // 4. Le jeu pirate, signé avec la clé volée… et accepté par la console
    let jeuPirate = Data("Jeu pirate".utf8)
    let signaturePirate = try! cleRetrouvee.signature(for: jeuPirate)   // une signature CryptoKit normale
    print("La console accepte le jeu pirate ?", clePubliqueConsole.isValidSignature(signaturePirate, for: jeuPirate))
}

//: ## 5. Le contrôle : avec un nonce tiré au hasard, l'attaque échoue
let signatureA = try! cleFabricant.signature(for: jeu1)   // CryptoKit tire un nouveau nonce à chaque fois
let signatureB = try! cleFabricant.signature(for: jeu2)
print("Même partie r avec des nonces aléatoires ?", partieR(signatureA) == partieR(signatureB))
let attaqueAleatoire = retrouverClePrivee(message1: jeu1, signature1: signatureA, message2: jeu2, signature2: signatureB)
print("Clé retrouvée avec des nonces aléatoires ?", attaqueAleatoire != nil)

/*:
 - Experiment: Remplacez `nonceFixe` par **deux nonces différents** pour les jeux 1 et 2 (par exemple deux phrases différentes). L'attaque ne trouve plus rien.

 ## ✅ Résultats attendus et explications
 - **Les deux signatures sont valides ?** → **true**. *Pourquoi :* l'erreur de Sony ne se voit pas à la vérification. Les signatures sont parfaitement conformes : c'est ce qui la rend si dangereuse.
 - **Même partie r ?** → **true**. *Pourquoi :* r ne dépend que du nonce. Même nonce, même r : l'erreur est visible par **n'importe qui** qui compare deux signatures.
 - **C'est bien la clé du fabricant ?** → **true**. *Pourquoi :* avec deux signatures qui partagent le même nonce, deux équations suffisent à retrouver le nonce, puis la clé privée.
 - **La console accepte le jeu pirate ?** → **true**. *Pourquoi :* la signature pirate est faite avec la vraie clé privée. Pour la console, elle est indiscernable d'une signature du fabricant.
 - **Avec des nonces aléatoires** → **false** et **false**. *Pourquoi :* chaque signature a son propre nonce, les parties r diffèrent et le calcul ne s'applique plus.

 **À retenir**
 - En ECDSA, le nonce doit être **unique et imprévisible** à chaque signature. Le réutiliser, ou le rendre prévisible, livre la clé privée.
 - C'est l'une des raisons de la conception d'**Ed25519**, dont le nonce est calculé à partir de la clé et du message, sans dépendre d'un générateur d'aléa. La RFC 6979 apporte la même protection à ECDSA.
 - Le lien avec le module 1 : **encore une affaire de hasard**.

 ---
 ### Équivalent Java
 Java, comme CryptoKit, **ne permet pas de choisir le nonce** d'une signature ECDSA : chaque appel tire un nouveau nonce, ce qui rend l'erreur de Sony impossible avec l'API standard.
 ```java
 Signature ecdsa = Signature.getInstance("SHA256withECDSA");   // nonce aléatoire à chaque signature
 ```
 ### Équivalent OpenSSL
 ```bash
 # Deux signatures du même fichier : elles diffèrent, car le nonce change
 openssl dgst -sha256 -sign ec.pem -out sig1.sig document.txt
 openssl dgst -sha256 -sign ec.pem -out sig2.sig document.txt
 cmp sig1.sig sig2.sig || echo "différentes : nonces différents"
 ```

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)
 */
