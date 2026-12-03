package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static org.junit.jupiter.api.Assertions.assertEquals;

import io.github.amayur.openfhe.*;
import org.junit.jupiter.api.Test;

// port of openfhe-python examples/binfhe/eval-sign.py
public class EvalSignTest {
    @Test
    public void evalSign() {
        // Sample Program: Step 1: Set CryptoContext
        BinFHEContext cc = new BinFHEContext();
        // Set the ciphertext modulus to be 1 << 17
        // Note that normally we do not use this way to obtain the input ciphertext.
        // Instead, we assume that an LWE ciphertext with large ciphertext
        // modulus is already provided (e.g., by extracting from a CKKS ciphertext).
        // However, we do not provide such a step in this example.
        // Therefore, we use a brute force way to create a large LWE ciphertext.
        int logQ = 17;
        cc.GenerateBinFHEContext(STD128, false, logQ, 0, BINFHE_METHOD.GINX, false);

        long Q = 1L << logQ;
        int q = 4096;
        long factor = 1L << (int) (logQ - Math.log(q) / Math.log(2));
        long p = cc.GetMaxPlaintextSpace() * factor;

        // Sample Program: Step 2: Key Generation
        LWEPrivateKey sk = cc.KeyGen();
        System.out.println("Generating the bootstrapping keys...");
        cc.BTKeyGen(sk);
        System.out.println("Completed the key generation...");

        // Sample Program: Step 3: Extract the MSB and decrypt to check the result
        // Note that we check for 8 different numbers
        for (int i = 0; i < 8; i++) {
            // We first encrypt with large Q
            LWECiphertext ct1 = cc.Encrypt(sk, p / 2 + i - 3, BINFHE_OUTPUT.LARGE_DIM, p, Q);
            // Get the MSB
            ct1 = cc.EvalSign(ct1);
            long result = cc.Decrypt(sk, ct1, 2);
            System.out.println("Input :" + i + ". Expected sign :" + (i >= 3 ? 1 : 0) + ". Evaluated sign: " + result);
            assertEquals(i >= 3 ? 1 : 0, result);
        }
    }
}
