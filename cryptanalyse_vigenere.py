# Sorbonne Université 3I024 2023-2024
# TME 2 : Cryptanalyse du chiffre de Vigenere
#
# Etudiant.e 1 : NOM ET NUMERO D'ETUDIANT
# Etudiant.e 2 : NOM ET NUMERO D'ETUDIANT

import sys, getopt, string, math

# Alphabet français
alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# Fréquence moyenne des lettres en français
# À modifier
freq_FR = [0.09213414037491088,0.010354463742221126,0.030178915678726964,0.03753683726285317,0.17174710607479665,0.010939030914707838,0.01061497737343803,0.010717912027723734,0.07507240372750529,0.003832727374391129,6.989390105819367e-05,0.061368115927295096,0.026498684088462805,0.07030818127173859, 0.049140495636714375, 0.023697844853330825,0.010160031617459242,0.06609294363882899,0.07816806814528274,0.07374314880919855,0.06356151362232132,0.01645048271269667,1.14371838095226e-05,0.004071637436190045,0.0023001447439151006,0.0012263202640210343]

# Chiffrement César
def chiffre_cesar(txt, key):
    """
    Documentation à écrire
    """
    res = ""
    for c in txt:
        res = res + chr((ord(c)-ord('A')+key)%26+ord('A'))
    return res

# Déchiffrement César
def dechiffre_cesar(txt, key):
    """
    Documentation à écrire
    """
    res = ""
    for c in txt:
        res = res + chr((ord(c)-ord('A')-key)%26+ord('A'))
    return res

# Chiffrement Vigenere
def chiffre_vigenere(txt, key):
    """
    Documentation à écrire
    """
    res= ""
    for i in range(len(txt)):
        j = i % len(key)
        c = chr((ord(txt[i])-ord('A')+key[j])%26 + ord('A'))
        res = res +c
    return res

# Déchiffrement Vigenere
def dechiffre_vigenere(txt, key):
    """
    Documentation à écrire
    """
    res= ""
    for i in range(len(txt)):
        j = i % len(key)
        c = chr((ord(txt[i])-ord('A')-key[j])%26 + ord('A'))
        res = res +c
    return res

# Analyse de fréquences
def freq(txt):
    """
    Documentation à écrire
    """
    hist = [0.0] * len(alphabet)
    for c in txt:
        hist[alphabet.index(c)] += 1
    return hist

# Renvoie l'indice dans l'alphabet
# de la lettre la plus fréquente d'un texte
def lettre_freq_max(txt):
    """
    Documentation à écrire
    """
    l = freq(txt)
    i = l.index(max(l))
    return i

# indice de coïncidence
def indice_coincidence(hist):
    """
    Documentation à écrire
    """
    ic = 0.0
    n = sum(hist)
    for x in hist:
        ic += (x*(x-1))/(n*(n-1))
    return ic

# Recherche la longueur de la clé
def longueur_clef(cipher):
    """
    Documentation à écrire
    """
    max_mean_ic = 0
    for i in range(1,21):
        columns = [cipher[j::i] for j in range(i)]
        ic = [indice_coincidence(freq(c)) for c in columns]
        if sum(ic)/i > max_mean_ic:
            max_mean_ic = sum(ic)/i
            key_length = i
        if max_mean_ic > 0.06:
            break
    return key_length
    
# Renvoie le tableau des décalages probables étant
# donné la longueur de la clé
# en utilisant la lettre la plus fréquente
# de chaque colonne
def clef_par_decalages(cipher, key_length):
    """
    Documentation à écrire
    """
    decalages=[0]*key_length
    for i in range(key_length):
        columns = cipher[i::key_length]
        decalages[i] = (lettre_freq_max(columns) - 4) % 26
    return decalages

# Cryptanalyse V1 avec décalages par frequence max
def cryptanalyse_v1(cipher):
    """
    Documentation à écrire
    """
    key_length = longueur_clef(cipher)
    decalages = clef_par_decalages(cipher, key_length)
    return dechiffre_vigenere(cipher, decalages)


################################################################


### Les fonctions suivantes sont utiles uniquement
### pour la cryptanalyse V2.

# Indice de coincidence mutuelle avec décalage
def indice_coincidence_mutuelle(h1,h2,d):
    """
    Documentation à écrire
    """
    icm = 0.0
    n = sum(h1) * sum(h2)
    for i in range(len(h1)):
        icm += (h1[i]*h2[(i+d)%26])/n
    return icm

# Renvoie le tableau des décalages probables étant
# donné la longueur de la clé
# en comparant l'indice de décalage mutuel par rapport
# à la première colonne
def tableau_decalages_ICM(cipher, key_length):
    """
    Documentation à écrire
    """
    decalages=[0]*key_length
    columns = [cipher[j::key_length] for j in range(key_length)]
    for i in range(key_length):
        icm = [indice_coincidence_mutuelle(freq(columns[0]),freq(columns[i]),d) for d in range(26)]
        decalages[i] = icm.index(max(icm))
    return decalages

# Cryptanalyse V2 avec décalages par ICM
def cryptanalyse_v2(cipher):
    """
    Documentation à écrire
    """
    key_length = longueur_clef(cipher)
    decalages = tableau_decalages_ICM(cipher, key_length)
    txt_cesar = dechiffre_vigenere(cipher, decalages)
    key = lettre_freq_max(txt_cesar) - 4
    return dechiffre_cesar(txt_cesar, key)


################################################################


### Les fonctions suivantes sont utiles uniquement
### pour la cryptanalyse V3.

# Prend deux listes de même taille et
# calcule la correlation lineaire de Pearson
def correlation(L1,L2):
    """
    Documentation à écrire
    """
    n = len(L1)
    m1 = sum(L1)/n
    m2 = sum(L2)/n
    num = sum([(L1[i]-m1)*(L2[i]-m2) for i in range(n)])
    den1 = math.sqrt(sum([(L1[i]-m1)**2 for i in range(n)]))
    den2 = math.sqrt(sum([(L2[i]-m2)**2 for i in range(n)]))
    res = num/(den1*den2)
    return round(res,10)

# Renvoie la meilleur clé possible par correlation
# étant donné une longueur de clé fixée
def clef_correlations(cipher, key_length):
    """
    Documentation à écrire
    """
    key=[0]*key_length
    score = 0.0
    for i in range(key_length):
        columns = cipher[i::key_length]
        hist = freq(columns)
        max_c = 0.0
        for d in range(26):
            txt = dechiffre_cesar(columns,d)
            hist2 = freq(txt)
            c = correlation(hist2,freq_FR)
            if c > max_c:
                max_c = c
                key[i] = d
        score += max_c
    score /= key_length
    return (score, key)

# Cryptanalyse V3 avec correlations
def cryptanalyse_v3(cipher):
    """
    Documentation à écrire
    """
    max_score = 0.0
    for i in range(1,21):
        (score, key) = clef_correlations(cipher,i)
        if score > max_score:
            max_score = score
            best_key = key
    return dechiffre_vigenere(cipher, best_key)


################################################################
# NE PAS MODIFIER LES FONCTIONS SUIVANTES
# ELLES SONT UTILES POUR LES TEST D'EVALUATION
################################################################


# Lit un fichier et renvoie la chaine de caracteres
def read(fichier):
    f=open(fichier,"r")
    txt=(f.readlines())[0].rstrip('\n')
    f.close()
    return txt

# Execute la fonction cryptanalyse_vN où N est la version
def cryptanalyse(fichier, version):
    cipher = read(fichier)
    if version == 1:
        return cryptanalyse_v1(cipher)
    elif version == 2:
        return cryptanalyse_v2(cipher)
    elif version == 3:
        return cryptanalyse_v3(cipher)

def usage():
    print ("Usage: python3 cryptanalyse_vigenere.py -v <1,2,3> -f <FichierACryptanalyser>", file=sys.stderr)
    sys.exit(1)

def main(argv):
    size = -1
    version = 0
    fichier = ''
    try:
        opts, args = getopt.getopt(argv,"hv:f:")
    except getopt.GetoptError:
        usage()
    for opt, arg in opts:
        if opt == '-h':
            usage()
        elif opt in ("-v"):
            version = int(arg)
        elif opt in ("-f"):
            fichier = arg
    if fichier=='':
        usage()
    if not(version==1 or version==2 or version==3):
        usage()

    print("Cryptanalyse version "+str(version)+" du fichier "+fichier+" :")
    print(cryptanalyse(fichier, version))
    
if __name__ == "__main__":
   main(sys.argv[1:])
