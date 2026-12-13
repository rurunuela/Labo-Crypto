/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)

 # Module 3 · 4 — ChaCha20-Poly1305, l'autre chiffrement authentifié
 **La question :** existe-t-il une alternative à AES-GCM ? Et sa structure est-elle différente ?

 **Ce que montre cette page :**
 1. le même message chiffré avec ChaCha20-Poly1305 : nonce (12) ‖ chiffré ‖ tag (16), **la même structure** qu'AES-GCM ;
 2. la même valeur qu'en Java, avec la même clé et le même nonce ;
 3. un octet modifié : refus, comme en GCM.

 - Note: ChaCha20 est un chiffrement en flot conçu par Daniel J. Bernstein ; Poly1305 calcule le tag. Il est rapide même **sans accélération matérielle AES**, d'où son usage sur les téléphones. On le trouve dans TLS 1.3 et WireGuard. La clé fait toujours 32 octets.
 */
import CryptoKit
import Foundation

let cle = SymmetricKey(data: Data(hexa: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
let nonceFixe = try! ChaChaPoly.Nonce(data: Data(hexa: "a0a1a2a3a4a5a6a7a8a9aaab"))   // fixé pour la démo seulement
let bonjour = Data("Bonjour labo".utf8)

//: ## 1. La même structure qu'AES-GCM
let boite = try! ChaChaPoly.seal(bonjour, using: cle, nonce: nonceFixe)
afficher("combined", boite.combined)
afficher("  chiffré", boite.ciphertext)
afficher("  tag    ", boite.tag)

//: ## 2. Ouvrir, puis modifier un octet
let clair = try! ChaChaPoly.open(boite, using: cle)
print("Déchiffré :", String(decoding: clair, as: UTF8.self))

let alteree = try! ChaChaPoly.SealedBox(combined: boite.combined.enModifiant(position: 12, xor: 0x01))
do {
    _ = try ChaChaPoly.open(alteree, using: cle)
    print("Chiffré modifié : accepté ?!")
} catch {
    print("Chiffré modifié d'un bit : refusé (\(error))")
}

/*:
 ## ✅ Résultats attendus et explications
 Valeurs vérifiées avec Java (`ChaCha20-Poly1305`, JDK 25).
 - **combined** → **40 octets** : `a0a1a2a3a4a5a6a7a8a9aaab` `4ec416352293b08dcc6e917b` `b1888fb5ba025904bd906316fbed9877`. *Pourquoi :* nonce (12) + chiffré (12) + tag (16), comme en AES-GCM.
 - **Déchiffré** → « Bonjour labo ».
 - **Chiffré modifié** → **refusé** (`authenticationFailure`).

 **À retenir :** AES-GCM et ChaCha20-Poly1305 sont les deux chiffrements authentifiés par défaut aujourd'hui. Mêmes tailles, même structure, même règle d'or : **jamais deux fois le même nonce** avec la même clé.

 ---
 ### Équivalent Java (atelier 3, bonus 7)
 ```java
 Cipher chacha = Cipher.getInstance("ChaCha20-Poly1305");
 chacha.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(cle32, "ChaCha20"), new IvParameterSpec(nonce));
 byte[] chiffreEtTag = chacha.doFinal("Bonjour labo".getBytes(StandardCharsets.UTF_8));
 ```

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
