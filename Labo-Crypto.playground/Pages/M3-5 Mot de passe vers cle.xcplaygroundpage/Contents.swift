/*:
 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)

 # Module 3 · 5 — D'un mot de passe à une clé : PBKDF2
 **La question :** une clé AES fait 16 ou 32 octets aléatoires. Un mot de passe, lui, a une longueur quelconque et peu de hasard. Comment passer de l'un à l'autre ?

 **Ce que montre cette page :**
 1. **PBKDF2 écrit à la main**, en quelques lignes, avec le HMAC du module 2 (CryptoKit ne propose pas PBKDF2) ;
 2. **la même clé et le même IV qu'OpenSSL** (`openssl enc -pbkdf2 -P`, TP 3) ;
 3. le même calcul par CommonCrypto, le code natif d'Apple, et la différence de vitesse ;
 4. le **sel** : un sel différent donne une clé totalement différente ;
 5. le **coût** : 1 itération contre 600 000.

 - Note: La dérivation **n'augmente pas le hasard** du mot de passe. Elle rend chaque essai de l'attaquant plus coûteux. Un mot de passe faible reste faible.
 */
import Foundation

let motDePasse = "labo"
let sel = Data(hexa: "0011223344556677")
let iterations = 600_000

//: ## 1 et 2. PBKDF2 fait main, comparé à OpenSSL
//: 48 octets : les 32 premiers forment la clé AES-256, les 16 suivants l'IV (comme `openssl enc -aes-256-cbc -pbkdf2`).
let (derive, dureeFaitMain) = chronometrer { pbkdf2FaitMain(motDePasse: motDePasse, sel: sel, iterations: iterations, longueur: 48) }
let cleDerivee = derive.prefix(32)
let ivDerive = derive.suffix(16)
print("Clé :", cleDerivee.hex)
print("IV  :", ivDerive.hex)
print("Durée (fait main) :", String(format: "%.2f", dureeFaitMain), "s")

let cleOpenSSL = "a511029b9fbb3702d0d2f3b910f579824945715fe01bfd3b9ea96cc58259648f"
let ivOpenSSL = "a7beea01be9e62a729d47109e63860a4"
print("Identique à OpenSSL ?", cleDerivee.hex == cleOpenSSL && ivDerive.hex == ivOpenSSL)

//: ## 3. Le même calcul par CommonCrypto
#if canImport(CommonCrypto)
let (deriveApple, dureeApple) = chronometrer { pbkdf2CommonCrypto(motDePasse: motDePasse, sel: sel, iterations: iterations, longueur: 48) }
print("CommonCrypto, identique ?", deriveApple == derive)
print("Durée (CommonCrypto) :", String(format: "%.2f", dureeApple), "s")
#endif

//: ## 4. Le sel change, tout change
//: Ici, 1 000 itérations suffisent pour comparer, et la page reste rapide.
let autreSel = Data(hexa: "0011223344556678")
let cleSel77 = pbkdf2FaitMain(motDePasse: motDePasse, sel: sel, iterations: 1_000, longueur: 32)
let cleSel78 = pbkdf2FaitMain(motDePasse: motDePasse, sel: autreSel, iterations: 1_000, longueur: 32)
print("Même mot de passe, sel …77 :", cleSel77.hex)
print("Même mot de passe, sel …78 :", cleSel78.hex)

//: ## 5. Le coût d'un essai pour l'attaquant
let (_, duree1) = chronometrer { pbkdf2FaitMain(motDePasse: motDePasse, sel: sel, iterations: 1, longueur: 32) }
print("1 itération :", String(format: "%.6f", duree1), "s par essai")
print("600 000 itérations :", String(format: "%.2f", dureeFaitMain), "s par essai")

/*:
 - Experiment: Passez `iterations` à 2 048 (la valeur par défaut d'`openssl pkey` pour une clé privée exportée avec un mot de passe, vérifiée avec OpenSSL 3.0) : le calcul devient environ 300 fois plus rapide… pour vous comme pour l'attaquant.

 ## ✅ Résultats attendus et explications
 Valeurs de référence : `openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -S 0011223344556677 -pass pass:labo -P` (OpenSSL 3).
 - **Clé** → `a511029b9fbb3702d0d2f3b910f579824945715fe01bfd3b9ea96cc58259648f`
 - **IV** → `a7beea01be9e62a729d47109e63860a4`
 - **Identique à OpenSSL ?** → **true**. *Pourquoi :* PBKDF2 est normalisé (RFC 8018) ; quelques lignes de HMAC suffisent à le réécrire, et tous les outils tombent d'accord. C'est aussi l'exercice 4 de l'atelier, en Java.
 - **CommonCrypto, identique ?** → **true**, et nettement plus rapide. *Pourquoi :* même algorithme, mais du code natif optimisé. L'attaquant, lui, utilise des cartes graphiques : c'est pourquoi on règle le nombre d'itérations aussi haut que le supporte l'utilisateur.
 - **Sel …77 et sel …78** (1 000 itérations) → `edebc8c4…` et `878d4643…` : deux clés **sans rapport**. *Pourquoi :* le sel entre dans chaque calcul. Deux personnes qui ont le même mot de passe n'ont pas la même clé, et les tables précalculées ne servent à rien.
 - **Le coût** → une itération prend quelques microsecondes ; 600 000 itérations prennent de l'ordre de la seconde (quelques secondes pour la version faite main dans le playground). Chaque mot de passe essayé par l'attaquant coûte autant.

 **À remarquer :** avec `-aes-128-cbc`, OpenSSL ne garde que 32 octets : la clé AES-128 est `a511029b…f57982` (le début de la même suite) et l'IV `4945715f…59648f`. La dérivation produit une suite d'octets ; l'outil la découpe selon ses besoins.

 **Aujourd'hui :** l'OWASP recommande Argon2id en premier choix (il exige aussi de la mémoire, ce qui gêne les cartes graphiques), ou PBKDF2-HMAC-SHA256 avec 600 000 itérations quand la conformité FIPS est exigée.

 ---
 ### Équivalent Java (atelier 3, exercice 4)
 ```java
 SecretKeyFactory pbkdf2 = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
 PBEKeySpec spec = new PBEKeySpec("labo".toCharArray(), sel, 600_000, 48 * 8);
 byte[] derive = pbkdf2.generateSecret(spec).getEncoded();   // 32 octets de clé, puis 16 d'IV
 ```

 [◀︎ Précédent](@previous) · [Sommaire](Sommaire)
 */
