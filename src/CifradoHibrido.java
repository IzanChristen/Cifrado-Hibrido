// Código traducido al castellano y con comentarios y mensajes en pantalla también en castellano
// Mantiene exactamente la misma funcionalidad que tu versión original.

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.text.SimpleDateFormat;
import java.util.Base64;
import java.util.Date;
import java.util.Scanner;

public class CifradoHibrido {

    public static class DigitalSignature {

        public static byte[] sign(byte[] datos, PrivateKey clavePrivada) throws Exception {
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(clavePrivada);
            signature.update(datos);
            return signature.sign();
        }

        public static boolean verify(byte[] datos, byte[] firma, PublicKey clavePublica) throws Exception {
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initVerify(clavePublica);
            signature.update(datos);
            return signature.verify(firma);
        }
    }

    public static class Certificate {

        public static void generate(String subject, PublicKey publicKey, String issuer,
                                    String expiryDate, PrivateKey caPrivateKey, String archivoDestino) throws Exception {
            String publicKeyB64 = Base64.getEncoder().encodeToString(publicKey.getEncoded());
            String payload = subject + "|" + publicKeyB64 + "|" + expiryDate;
            byte[] firma = DigitalSignature.sign(payload.getBytes(StandardCharsets.UTF_8), caPrivateKey);
            String firmaB64 = Base64.getEncoder().encodeToString(firma);

            // Crear archivo .txt
            try (PrintWriter pw = new PrintWriter(new FileOutputStream(archivoDestino))) {
                pw.println("Subject: " + subject);
                pw.println("PublicKey: " + publicKeyB64);
                pw.println("Issuer: " + issuer);
                pw.println("Expiry: " + expiryDate);
                pw.println("Signature: " + firmaB64);
            }
        }

        public static String verify(String archivoCertificado, PublicKey caPublicKey) throws Exception {
            File f = new File(archivoCertificado);
            if (!f.exists()) {
                return "CERTIFICADO INVALIDO: archivo no encontrado (" + archivoCertificado + ").";
            }

            BufferedReader br = new BufferedReader(new FileReader(f));
            String line;
            String subject = null;
            String publicKeyB64 = null;
            String issuer = null;
            String expiry = null;
            String signatureB64 = null;

            while ((line = br.readLine()) != null) {
                line = line.trim();
                if (line.startsWith("Subject:")) {
                    subject = line.substring("Subject:".length()).trim();
                } else if (line.startsWith("PublicKey:")) {
                    publicKeyB64 = line.substring("PublicKey:".length()).trim();
                } else if (line.startsWith("Issuer:")) {
                    issuer = line.substring("Issuer:".length()).trim();
                } else if (line.startsWith("Expiry:")) {
                    expiry = line.substring("Expiry:".length()).trim();
                } else if (line.startsWith("Signature:")) {
                    signatureB64 = line.substring("Signature:".length()).trim();
                }
            }
            br.close();

            if (subject == null || publicKeyB64 == null || issuer == null || expiry == null || signatureB64 == null) {
                return "CERTIFICADO INVALIDO: campos no encontrados o formato incorrecto.";
            }

            String payload = subject + "|" + publicKeyB64 + "|" + expiry;
            byte[] firma = Base64.getDecoder().decode(signatureB64);

            boolean sigOk;
            try {
                sigOk = DigitalSignature.verify(payload.getBytes(StandardCharsets.UTF_8), firma, caPublicKey);
            } catch (Exception e) {
                return "CERTIFICADO INVALIDO: error comprobando firma (" + e.getMessage() + ").";
            }
            if (!sigOk) {
                return "CERTIFICADO INVALIDO: firma incorrecta.";
            }

            // Comprobar caducidad
            SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd");
            Date hoy = new Date();
            Date fechaExpiry;
            try {
                fechaExpiry = sdf.parse(expiry);
            } catch (Exception e) {
                return "CERTIFICADO INVALIDO: formato de fecha incorrecto.";
            }
            if (hoy.after(fechaExpiry)) {
                return "CERTIFICADO INVALIDO: caducado el " + expiry + ".";
            }

            return "CERTIFICADO VÁLIDO. Subject=" + subject + ", Issuer=" + issuer + ", Expiry=" + expiry + ".";
        }
    }

    private static String bytesAHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    private static String toBase64(byte[] b) { return Base64.getEncoder().encodeToString(b); }
    private static byte[] fromBase64(String s) { return Base64.getDecoder().decode(s); }

    public static void main(String[] args) {
        try {
            Scanner sc = new Scanner(System.in, StandardCharsets.UTF_8.name());
            System.out.println("Cifrado Híbrido, Firma Digital y Certificado Simulado\n");

            System.out.print("1) Introduce el mensaje secreto a cifrar: ");
            String mensajeOriginal = sc.nextLine();

            // Generar clave
            KeyGenerator keyGen = KeyGenerator.getInstance("AES");
            keyGen.init(128);
            SecretKey claveAES = keyGen.generateKey();
            System.out.println("\nClave AES generada (128 bits).");

            // Cifrar mensaje
            Cipher cipherAES = Cipher.getInstance("AES/CBC/PKCS5Padding");
            byte[] iv = new byte[16];
            SecureRandom sr = new SecureRandom();
            sr.nextBytes(iv);
            IvParameterSpec ivSpec = new IvParameterSpec(iv);
            cipherAES.init(Cipher.ENCRYPT_MODE, claveAES, ivSpec);
            byte[] ciphertext = cipherAES.doFinal(mensajeOriginal.getBytes(StandardCharsets.UTF_8));
            String ciphertextB64 = toBase64(iv) + ":" + toBase64(ciphertext);

            System.out.println("\nMensaje ORIGINAL: " + mensajeOriginal);
            System.out.println("Mensaje cifrado: " + ciphertextB64);

            // Claves RSA para cifrar la clave AES
            KeyPairGenerator kpgRSA = KeyPairGenerator.getInstance("RSA");
            kpgRSA.initialize(2048);
            KeyPair parRSA_Cifrado = kpgRSA.generateKeyPair();
            PublicKey rsaPublic_Cifrado = parRSA_Cifrado.getPublic();
            PrivateKey rsaPrivate_Cifrado = parRSA_Cifrado.getPrivate();
            System.out.println("\nPar de claves RSA generado para proteger la clave AES.");

            // Cifrar clave AES con RSA
            Cipher cipherRSA = Cipher.getInstance("RSA/ECB/PKCS1Padding");
            cipherRSA.init(Cipher.ENCRYPT_MODE, rsaPublic_Cifrado);
            byte[] claveAES_cifrada = cipherRSA.doFinal(claveAES.getEncoded());

            System.out.println("Clave AES cifrada con RSA (Base64): " + toBase64(claveAES_cifrada));

            // Deshacer cifrado RSA y AES
            Cipher cipherRSAdec = Cipher.getInstance("RSA/ECB/PKCS1Padding");
            cipherRSAdec.init(Cipher.DECRYPT_MODE, rsaPrivate_Cifrado);
            byte[] claveAES_descifradaBytes = cipherRSAdec.doFinal(claveAES_cifrada);
            SecretKeySpec claveAES_recuperada = new SecretKeySpec(claveAES_descifradaBytes, "AES");
            System.out.println("\nClave AES descifrada correctamente con la clave privada RSA.");

            // Descifrar mensaje original
            String[] partes = ciphertextB64.split(":");
            byte[] ivRec = fromBase64(partes[0]);
            byte[] ctRec = fromBase64(partes[1]);
            Cipher cipherAESdec = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipherAESdec.init(Cipher.DECRYPT_MODE, claveAES_recuperada, new IvParameterSpec(ivRec));
            String mensajeDescifrado = new String(cipherAESdec.doFinal(ctRec), StandardCharsets.UTF_8);

            System.out.println("Mensaje descifrado con la clave AES recuperada: " + mensajeDescifrado);
            if (mensajeOriginal.equals(mensajeDescifrado)) {
                System.out.println("VERIFICACIÓN: El mensaje descifrado coincide con el original.\n");
            } else {
                System.out.println("ERROR: El mensaje descifrado NO coincide con el original.\n");
            }

            // parte 2
            KeyPairGenerator kpgFirma = KeyPairGenerator.getInstance("RSA");
            kpgFirma.initialize(2048);
            KeyPair parFirma = kpgFirma.generateKeyPair();
            PrivateKey firmaPrivada = parFirma.getPrivate();
            PublicKey firmaPublica = parFirma.getPublic();
            System.out.println("Claves RSA para firma generadas.");

            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hashMensaje = md.digest(mensajeOriginal.getBytes(StandardCharsets.UTF_8));
            System.out.println("Hash SHA-256 del mensaje: " + bytesAHex(hashMensaje));

            byte[] firma = DigitalSignature.sign(mensajeOriginal.getBytes(StandardCharsets.UTF_8), firmaPrivada);
            System.out.println("Firma digital (Base64): " + toBase64(firma));

            boolean firmaOK = DigitalSignature.verify(mensajeOriginal.getBytes(StandardCharsets.UTF_8), firma, firmaPublica);
            System.out.println("Verificación de la firma con el mensaje original: " + (firmaOK ? "VALIDA" : "INVALIDA"));

            String mensajeMod = mensajeOriginal + " (modificado)";
            boolean firmaFail = DigitalSignature.verify(mensajeMod.getBytes(StandardCharsets.UTF_8), firma, firmaPublica);
            System.out.println("Verificación con mensaje modificado: " + (firmaFail ? "VALIDA (ERROR)" : "INVALIDA (correcto)") + "\n");

            // parte 3
            KeyPairGenerator kpgCA = KeyPairGenerator.getInstance("RSA");
            kpgCA.initialize(2048);
            KeyPair parCA = kpgCA.generateKeyPair();
            PrivateKey caPrivada = parCA.getPrivate();
            PublicKey caPublica = parCA.getPublic();
            String nombreCA = "SimpleCA";
            System.out.println("CA simulada generada: " + nombreCA);

            System.out.print("Introduce el nombre del Subject para el certificado (ej: Alice): ");
            String nombreSubject = sc.nextLine().trim();
            if (nombreSubject.isEmpty()) nombreSubject = "Alice";

            System.out.print("Introduce días hasta la caducidad del certificado (por defecto 30): ");
            String diasStr = sc.nextLine().trim();
            int dias = 30;
            try { if (!diasStr.isEmpty()) dias = Integer.parseInt(diasStr); } catch (Exception ignored) {}

            SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd");
            Date hoy = new Date();
            long millis = hoy.getTime() + (long) dias * 24L * 3600L * 1000L;
            String expiry = sdf.format(new Date(millis));

            String archivoCert = nombreSubject + ".txt";
            Certificate.generate(nombreSubject, firmaPublica, nombreCA, expiry, caPrivada, archivoCert);
            System.out.println("Certificado generado en archivo: " + archivoCert);
            System.out.println("Contenido del certificado:");
            printFile(archivoCert);

            System.out.println("\nResultado de la validación del certificado: " + Certificate.verify(archivoCert, caPublica));

            System.out.println("\nPrueba: modificar el certificado para simular corrupción.");
            modifyCertificateField(archivoCert, "Subject", nombreSubject + "_MODIFICADO");
            System.out.println("Archivo del certificado modificado:");
            printFile(archivoCert);
            System.out.println("Resultado tras modificación: " + Certificate.verify(archivoCert, caPublica));

            System.out.println("\nRegenerando el certificado original...");
            Certificate.generate(nombreSubject, firmaPublica, nombreCA, expiry, caPrivada, archivoCert);
            printFile(archivoCert);
            System.out.println("Validación final: " + Certificate.verify(archivoCert, caPublica));

            // BONUS 
            System.out.println("\nGestionar múltiples mensajes con la misma CA y certificado.");
            boolean salir = false;
            while (!salir) {
                System.out.println("\nOpciones:");
                System.out.println("  1) Cifrar un nuevo mensaje con AES y proteger la clave con RSA");
                System.out.println("  2) Firmar un mensaje y verificarlo usando la clave pública del certificado");
                System.out.println("  3) Validar el certificado actual");
                System.out.println("  4) Crear y Salir");
                System.out.print("Elige una opción (1-4): ");
                String op = sc.nextLine().trim();

                switch (op) {
                    case "1":
                        System.out.print("Introduce el nuevo mensaje a cifrar: ");
                        String nuevo = sc.nextLine();

                        KeyGenerator kga = KeyGenerator.getInstance("AES");
                        kga.init(128);
                        SecretKey claveNueva = kga.generateKey();

                        byte[] ivn = new byte[16];
                        sr.nextBytes(ivn);
                        IvParameterSpec ivSpecN = new IvParameterSpec(ivn);
                        Cipher caesN = Cipher.getInstance("AES/CBC/PKCS5Padding");
                        caesN.init(Cipher.ENCRYPT_MODE, claveNueva, ivSpecN);
                        byte[] ctN = caesN.doFinal(nuevo.getBytes(StandardCharsets.UTF_8));
                        String ctNB64 = toBase64(ivn) + ":" + toBase64(ctN);

                        Cipher rsaEnc = Cipher.getInstance("RSA/ECB/PKCS1Padding");
                        rsaEnc.init(Cipher.ENCRYPT_MODE, rsaPublic_Cifrado);
                        byte[] aesEnc = rsaEnc.doFinal(claveNueva.getEncoded());

                        System.out.println("Mensaje cifrado (IV:CT Base64): " + ctNB64);
                        System.out.println("Clave AES cifrada con RSA (Base64): " + toBase64(aesEnc));
                        break;

                    case "2":
                        System.out.print("Introduce el mensaje a firmar: ");
                        String msgFirmar = sc.nextLine();
                        byte[] sig = DigitalSignature.sign(msgFirmar.getBytes(StandardCharsets.UTF_8), firmaPrivada);
                        System.out.println("Firma (Base64): " + toBase64(sig));

                        PublicKey pubFromCert = loadPublicKeyFromCertFile(archivoCert);
                        if (pubFromCert == null) {
                            System.out.println("No se pudo recuperar la clave pública del certificado.");
                        } else {
                            boolean ok = DigitalSignature.verify(msgFirmar.getBytes(StandardCharsets.UTF_8), sig, pubFromCert);
                            System.out.println("Verificación con la clave pública del certificado: " + (ok ? "VALIDA" : "INVALIDA"));
                        }
                        break;

                    case "3":
                        System.out.println(Certificate.verify(archivoCert, caPublica));
                        break;

                    case "4":
                        salir = true;
                        break;

                    default:
                        System.out.println("Opción desconocida. Intenta de nuevo.");
                }
            }

            sc.close();

        } catch (Exception e) {
            System.err.println("Se ha producido un error: " + e.getMessage());
            e.printStackTrace();
        }
    }


    // Metodos
    private static void printFile(String archivo) {
        File f = new File(archivo);
        if (!f.exists()) {
            System.out.println("[NO EXISTE " + archivo + "]");
            return;
        }
        try (BufferedReader br = new BufferedReader(new FileReader(f))) {
            String line;
            while ((line = br.readLine()) != null) System.out.println(line);
        } catch (IOException e) {
            System.out.println("[ERROR leyendo archivo: " + e.getMessage() + "]");
        }
    }

    private static void modifyCertificateField(String archivo, String campo, String nuevoValor) {
        File f = new File(archivo);
        if (!f.exists()) return;
        try {
            BufferedReader br = new BufferedReader(new FileReader(f));
            StringBuilder sb = new StringBuilder();
            String line;
            boolean encontrado = false;

            while ((line = br.readLine()) != null) {
                if (line.startsWith(campo + ":")) {
                    sb.append(campo).append(": ").append(nuevoValor).append(System.lineSeparator());
                    encontrado = true;
                } else {
                    sb.append(line).append(System.lineSeparator());
                }
            }

            br.close();

            if (!encontrado) {
                sb.append(campo).append(": ").append(nuevoValor).append(System.lineSeparator());
            }

            try (PrintWriter pw = new PrintWriter(new FileOutputStream(f))) {
                pw.print(sb.toString());
            }
        } catch (IOException e) {
            System.out.println("Error modificando certificado: " + e.getMessage());
        }
    }

    private static PublicKey loadPublicKeyFromCertFile(String archivo) {
        File f = new File(archivo);
        if (!f.exists()) return null;
        try (BufferedReader br = new BufferedReader(new FileReader(f))) {
            String line;
            String pkB64 = null;
            while ((line = br.readLine()) != null) {
                if (line.startsWith("PublicKey:")) {
                    pkB64 = line.substring("PublicKey:".length()).trim();
                    break;
                }
            }

            if (pkB64 == null) return null;

            byte[] keyBytes = Base64.getDecoder().decode(pkB64);
            X509EncodedKeySpec spec = new X509EncodedKeySpec(keyBytes);
            KeyFactory kf = KeyFactory.getInstance("RSA");
            return kf.generatePublic(spec);

        } catch (Exception e) {
            System.out.println("Error cargando clave pública desde certificado: " + e.getMessage());
            return null;
        }
    }
}
