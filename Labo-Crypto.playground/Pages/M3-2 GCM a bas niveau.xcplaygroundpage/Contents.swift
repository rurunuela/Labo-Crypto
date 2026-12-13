/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)

 # Module 3 · 2 — AES-GCM à bas niveau : nonce, chiffré, tag et AAD
 **La question :** au module 1, on a chiffré en GCM sans ouvrir la boîte. Qu'y a-t-il dedans, octet par octet ? Et que faut-il transmettre pour que Java puisse déchiffrer un message chiffré en Swift ?

 **Ce que montre cette page :**
 1. la forme `combined` de CryptoKit, **découpée à la main** : nonce (12) ‖ chiffré ‖ tag (16) ;
 2. ce que Java attend à la place : le chiffré ‖ tag, avec le nonce **à part** ;
 3. la boîte reconstruite à partir des trois morceaux, puis ouverte ;
 4. un octet modifié, ou un AAD différent : **refus**, aucun clair n'est rendu.

 - Important: Pour obtenir des valeurs reproductibles, cette page **fixe le nonce**. C'est réservé à la démonstration : en vrai, on laisse `seal` tirer un nouveau nonce à chaque message.
 */
import CryptoKit
import Foundation

let cle = SymmetricKey(data: Data(hexa: "000102030405060708090a0b0c0d0e0f"))
let nonceFixe = try! AES.GCM.Nonce(data: Data(hexa: "a0a1a2a3a4a5a6a7a8a9aaab"))
let bonjour = Data("Bonjour labo".utf8)
// L'AAD : des données transmises en clair, mais protégées par le tag.
let aad = Data("station=Asnieres".utf8)

//: ## 1. La forme `combined`, découpée à la main
let boite = try! AES.GCM.seal(bonjour, using: cle, nonce: nonceFixe, authenticating: aad)
let combine = [UInt8](boite.combined!)
afficher("combined", Data(combine))

let nonce = Data(combine[0..<12])
let chiffre = Data(combine[12..<(combine.count - 16)])
let tag = Data(combine[(combine.count - 16)...])
afficher("  nonce  ", nonce)
afficher("  chiffré", chiffre)
afficher("  tag    ", tag)

//: ## 2. Ce que Java attend
//: Java renvoie et attend `chiffré ‖ tag`, et reçoit le nonce à part (`GCMParameterSpec`).
let pourJava = chiffre + tag
afficher("Pour Java (chiffré ‖ tag)", pourJava)
print("Nonce à transmettre à part :", nonce.hex)

//: ## 3. Reconstruire la boîte à partir des trois morceaux
let boiteRecue = try! AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: chiffre, tag: tag)
let clair = try! AES.GCM.open(boiteRecue, using: cle, authenticating: aad)
print("Déchiffré :", String(decoding: clair, as: UTF8.self))

//: ## 4. Un octet modifié, ou un AAD différent
let chiffreAltere = chiffre.enModifiant(position: 0, xor: 0x01)
let boiteAlteree = try! AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: chiffreAltere, tag: tag)
do {
    _ = try AES.GCM.open(boiteAlteree, using: cle, authenticating: aad)
    print("Chiffré modifié : accepté ?!")
} catch {
    print("Chiffré modifié d'un bit : refusé (\(error))")
}
do {
    _ = try AES.GCM.open(boiteRecue, using: cle, authenticating: Data("station=Paris".utf8))
    print("AAD modifié : accepté ?!")
} catch {
    print("AAD modifié : refusé (\(error))")
}

//: ## 5. Sans AAD, qu'est-ce qui change ?
let boiteSansAAD = try! AES.GCM.seal(bonjour, using: cle, nonce: nonceFixe)
afficher("Chiffré sans AAD", boiteSansAAD.ciphertext)
afficher("Tag sans AAD    ", boiteSansAAD.tag)

/*:
 - Experiment: Modifiez un octet du **tag** au lieu du chiffré, ou passez une autre clé : le résultat est le même, un refus.

 ## ✅ Résultats attendus et explications
 Valeurs vérifiées avec Java (`AES/GCM/NoPadding`, JDK 25).
 - **combined** → **40 octets** : `a0a1a2a3a4a5a6a7a8a9aaab` `e8e956d111fc412ae619d76f` `38853d945334671bea106d2fae057a3d`. *Pourquoi :* nonce (12) + chiffré (12, la taille du message) + tag (16).
 - **Pour Java** → **28 octets** : `e8e956d111fc412ae619d76f38853d945334671bea106d2fae057a3d`. C'est exactement ce que renvoie `doFinal` en Java avec le même nonce et le même AAD. *Pourquoi :* les deux suivent la même norme ; seule la **mise en forme** diffère. C'est l'exercice 3 de l'atelier : découper le `combined` de Swift pour le donner à Java.
 - **Déchiffré** → « Bonjour labo ».
 - **Chiffré modifié** et **AAD modifié** → **refusé** (`authenticationFailure`). *Pourquoi :* le tag couvre le chiffré **et** l'AAD. Il est vérifié **avant** de rendre le moindre octet de clair. À comparer avec CTR (page M3-1), qui acceptait tout.
 - **Sans AAD** → le chiffré est **le même** (`e8e956d1…`), seul le tag change (`ae1cbac3…`). *Pourquoi :* l'AAD n'est pas chiffré ; il n'entre que dans le calcul du tag.

 **À retenir :** pour déchiffrer, Bob a besoin de la clé (transmise à part, module 4), du nonce, du chiffré, du tag, et de l'AAD s'il y en a un. Les noms et l'ordre changent selon les outils : Java appelle le nonce `iv` dans `GCMParameterSpec`.

 ---
 ### Équivalent Java (atelier 3, exercice 3)
 ```java
 byte[] recu = HexFormat.of().parseHex(combinedSwift);
 byte[] nonce = Arrays.copyOfRange(recu, 0, 12);
 byte[] chiffreEtTag = Arrays.copyOfRange(recu, 12, recu.length);
 Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
 gcm.init(Cipher.DECRYPT_MODE, new SecretKeySpec(cle, "AES"), new GCMParameterSpec(128, nonce));
 gcm.updateAAD("station=Asnieres".getBytes(StandardCharsets.UTF_8));
 byte[] clair = gcm.doFinal(chiffreEtTag);
 ```

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire) · [Suivant ▶︎](@next)
 */
