package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.amayur.openfhe.*;
import java.util.Random;
import org.junit.jupiter.api.Test;

// port of openfhe-python examples/pke/pre-buffer.py
public class PreBufferTest {
    static double ms(long start) {
        return (System.nanoTime() - start) / 1e6;
    }

    static boolean runDemoPre() {
        // Generate parameters.
        System.out.println("setting up BFV RNS crypto system");
        long startTime = System.nanoTime();
        long plaintextModulus = 65537; // can encode shorts

        CCParamsBFVRNS parameters = new CCParamsBFVRNS();
        parameters.SetPlaintextModulus(plaintextModulus);
        parameters.SetScalingModSize(60);

        CryptoContext cc = GenCryptoContext(parameters);
        System.out.println("\nParam generation time: " + ms(startTime) + " ms");

        // Turn on features
        cc.Enable(PKE);
        cc.Enable(KEYSWITCH);
        cc.Enable(LEVELEDSHE);
        cc.Enable(PRE);

        System.out.println("p = " + cc.GetPlaintextModulus());
        System.out.println("n = " + cc.GetCyclotomicOrder() / 2.0);
        System.out.println("log2 q = " + Math.log(cc.GetModulus()) / Math.log(2));
        System.out.println("r = " + cc.GetDigitSize());

        int ringsize = cc.GetRingDimension();
        System.out.println("Alice can encrypt " + ringsize * 2 + " bytes of data");

        // Perform Key Generation Operation
        System.out.println("\nRunning Alice key generation (used for source data)...");
        startTime = System.nanoTime();
        KeyPair keyPair1 = cc.KeyGen();
        System.out.println("Key generation time: " + ms(startTime) + " ms");
        if (!keyPair1.good()) {
            System.out.println("Alice Key generation failed!");
            return false;
        }

        // Encode source data
        int nshort = ringsize;
        Random random = new Random(1);
        long[] vShorts = new long[nshort];
        for (int i = 0; i < nshort; i++) vShorts[i] = random.nextInt(65537);
        Plaintext pt = cc.MakePackedPlaintext(vShorts);

        // Encryption
        startTime = System.nanoTime();
        Ciphertext ct1 = cc.Encrypt(keyPair1.publicKey(), pt);
        System.out.println("Encryption time: " + ms(startTime) + " ms");

        // Decryption of Ciphertext
        startTime = System.nanoTime();
        Plaintext ptDec1 = cc.Decrypt(keyPair1.secretKey(), ct1);
        System.out.println("Decryption time: " + ms(startTime) + " ms");
        ptDec1.SetLength(pt.GetLength());

        // Perform Key Generation Operation
        System.out.println("Bob Running key generation ...");
        startTime = System.nanoTime();
        KeyPair keyPair2 = cc.KeyGen();
        System.out.println("Key generation time: " + ms(startTime) + " ms");
        if (!keyPair2.good()) {
            System.out.println("Bob Key generation failed!");
            return false;
        }

        // Perform the proxy re-encryption key generation operation.
        // This generates the keys which are used to perform the key switching.
        System.out.println("\nGenerating proxy re-encryption key...");
        startTime = System.nanoTime();
        EvalKey reencryptionKey12 = cc.ReKeyGen(keyPair1.secretKey(), keyPair2.publicKey());
        System.out.println("Key generation time: " + ms(startTime) + " ms");

        // Re-Encryption
        startTime = System.nanoTime();
        Ciphertext ct2 = cc.ReEncrypt(ct1, reencryptionKey12);
        System.out.println("Re-Encryption time: " + ms(startTime) + " ms");

        // Decryption of Ciphertext
        startTime = System.nanoTime();
        Plaintext ptDec2 = cc.Decrypt(keyPair2.secretKey(), ct2);
        System.out.println("Decryption time: " + ms(startTime) + " ms");
        ptDec2.SetLength(pt.GetLength());

        long[] unpacked0 = pt.GetPackedValue();
        long[] unpacked1 = ptDec1.GetPackedValue();
        long[] unpacked2 = ptDec2.GetPackedValue();
        boolean good = true;

        // note that OpenFHE assumes that plaintext is in the range of -p/2..p/2
        // to recover 0...q simply add q if the unpacked value is negative
        for (int j = 0; j < pt.GetLength(); j++) {
            if (unpacked1[j] < 0) unpacked1[j] += plaintextModulus;
            if (unpacked2[j] < 0) unpacked2[j] += plaintextModulus;
        }

        // compare all the results for correctness
        for (int j = 0; j < pt.GetLength(); j++) {
            if (unpacked0[j] != unpacked1[j] || unpacked0[j] != unpacked2[j]) {
                System.out.println(j + ", " + unpacked0[j] + ", " + unpacked1[j] + ", " + unpacked2[j]);
                good = false;
            }
        }
        System.out.println(good ? "PRE passes" : "PRE fails");
        System.out.println("Execution Completed.");
        return good;
    }

    @Test
    public void preBuffer() {
        assertTrue(runDemoPre());
    }
}
