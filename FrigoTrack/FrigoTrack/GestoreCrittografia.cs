using System;
using System.IO;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace FrigoTrack
{
    // Gestisce lo scambio chiavi Diffie-Hellman e la cifratura autenticata (AES + HMAC)
    public class GestoreCrittografia
    {
        // Genera un esponente segreto casuale compreso tra 2 e (p - 1)
        public static BigInteger GeneraSegreto(BigInteger numeroPrimoP)
        {
            byte[] byteCasuali = new byte[16];
            using (var generatoreRng = RandomNumberGenerator.Create())
            {
                generatoreRng.GetBytes(byteCasuali);
            }
            BigInteger segreto = BigInteger.Abs(new BigInteger(byteCasuali));
            return (segreto % (numeroPrimoP - 2)) + 2;
        }

        // Esegue l'esponenziazione modulare: (base^esponente) mod modulo
        public static BigInteger CalcolaPotenzaModulare(BigInteger baseValore, BigInteger esponente, BigInteger modulo)
        {
            return BigInteger.ModPow(baseValore, esponente, modulo);
        }

        // Trasforma il segreto condiviso Diffie-Hellman in una chiave AES a 256 bit tramite SHA-256
        public static byte[] DerivaChiave(BigInteger segretoCondiviso)
        {
            using (SHA256 sha = SHA256.Create())
            {
                return sha.ComputeHash(segretoCondiviso.ToByteArray());
            }
        }

        // Cifra il testo con AES e applica un tag HMAC-SHA256 (schema Encrypt-then-MAC)
        public static void Cifra(string testoInChiaro, byte[] chiaveSimmetrica, out string testoCifratoBase64, out string tagAutenticazioneBase64)
        {
            // Genera un Vettore di Inizializzazione (IV) casuale per ogni messaggio
            byte[] vettoreInizializzazione = new byte[16];
            using (var generatoreRng = RandomNumberGenerator.Create())
            {
                generatoreRng.GetBytes(vettoreInizializzazione);
            }

            byte[] datiCifrati;
            using (Aes cifrarioAes = Aes.Create())
            {
                cifrarioAes.Key = chiaveSimmetrica;
                cifrarioAes.IV = vettoreInizializzazione;
                using (MemoryStream flussoMemoria = new MemoryStream())
                {
                    // Scrive l'IV in testa al flusso, seguito dal testo cifrato
                    flussoMemoria.Write(vettoreInizializzazione, 0, vettoreInizializzazione.Length);
                    using (CryptoStream flussoCrittografico = new CryptoStream(flussoMemoria, cifrarioAes.CreateEncryptor(), CryptoStreamMode.Write))
                    {
                        byte[] inputByte = Encoding.UTF8.GetBytes(testoInChiaro);
                        flussoCrittografico.Write(inputByte, 0, inputByte.Length);
                        flussoCrittografico.FlushFinalBlock();
                    }
                    datiCifrati = flussoMemoria.ToArray();
                }
            }

            testoCifratoBase64 = Convert.ToBase64String(datiCifrati);

            // Calcola il MAC su (IV + testo cifrato) per garantire integrità e autenticità
            using (HMACSHA256 hmac = new HMACSHA256(chiaveSimmetrica))
            {
                byte[] byteTag = hmac.ComputeHash(datiCifrati);
                tagAutenticazioneBase64 = Convert.ToBase64String(byteTag);
            }
        }

        // Verifica l'autenticità tramite HMAC e decifra il messaggio AES
        public static string Decifra(string testoCifratoBase64, string tagAutenticazioneBase64, byte[] chiaveSimmetrica)
        {
            byte[] datiCifrati = Convert.FromBase64String(testoCifratoBase64);
            byte[] tagAtteso = Convert.FromBase64String(tagAutenticazioneBase64);

            // Verifica prima il tag HMAC a tempo costante per prevenire attacchi timing
            using (HMACSHA256 hmac = new HMACSHA256(chiaveSimmetrica))
            {
                byte[] tagCalcolato = hmac.ComputeHash(datiCifrati);
                if (!CryptographicOperations.FixedTimeEquals(tagCalcolato, tagAtteso))
                {
                    return null; // Messaggio manomesso o chiave errata
                }
            }

            // Estrae i primi 16 byte che costituiscono l'IV
            byte[] vettoreInizializzazione = new byte[16];
            Array.Copy(datiCifrati, 0, vettoreInizializzazione, 0, 16);

            // Decifra la parte rimanente dei dati (dal byte 16 in poi)
            using (Aes cifrarioAes = Aes.Create())
            {
                cifrarioAes.Key = chiaveSimmetrica;
                cifrarioAes.IV = vettoreInizializzazione;
                using (MemoryStream flussoMemoria = new MemoryStream(datiCifrati, 16, datiCifrati.Length - 16))
                using (CryptoStream flussoCrittografico = new CryptoStream(flussoMemoria, cifrarioAes.CreateDecryptor(), CryptoStreamMode.Read))
                using (StreamReader lettoreFlusso = new StreamReader(flussoCrittografico, Encoding.UTF8))
                {
                    return lettoreFlusso.ReadToEnd();
                }
            }
        }
    }
}