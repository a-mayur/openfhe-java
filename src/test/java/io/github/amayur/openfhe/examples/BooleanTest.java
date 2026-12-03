package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static org.junit.jupiter.api.Assertions.assertEquals;

import io.github.amayur.openfhe.*;
import org.junit.jupiter.api.Test;

// port of openfhe-python examples/binfhe/boolean.py
public class BooleanTest {
    // (1 AND 1) OR (1 AND (NOT 1)) with the given bootstrapping method
    static long run(BINFHE_PARAMSET set, BINFHE_METHOD method) {
        // Sample Program: Step 1: Set CryptoContext
        BinFHEContext cc = new BinFHEContext();
        // STD128 is the security level of 128 bits of security based on LWE Estimator
        // and HE standard. Other common options are TOY, MEDIUM, STD192, and STD256.
        // MEDIUM corresponds to the level of more than 100 bits for both quantum and
        // classical computer attacks
        cc.GenerateBinFHEContext(set, method);

        // Sample Program: Step 2: Key Generation
        LWEPrivateKey sk = cc.KeyGen();
        System.out.println("Generating the bootstrapping keys...\n");
        // Generate the bootstrapping keys (refresh and switching keys)
        cc.BTKeyGen(sk);
        System.out.println("Completed the key generation.\n");

        // Sample Program: Step 3: Encryption
        // Encrypt two ciphertexts representing Boolean True (1).
        // By default, freshly encrypted ciphertexts are bootstrapped.
        // If you wish to get a fresh encryption without bootstrapping, write
        // ct1 = cc.Encrypt(sk, 1, FRESH)
        LWECiphertext ct1 = cc.Encrypt(sk, 1);
        LWECiphertext ct2 = cc.Encrypt(sk, 1);

        // Sample Program: Step 4: Evaluation
        // Compute (1 AND 1) = 1; Other binary gate options are OR, NAND, and NOR
        LWECiphertext ctAND1 = cc.EvalBinGate(AND, ct1, ct2);
        // Compute (NOT 1) = 0
        LWECiphertext ct2Not = cc.EvalNOT(ct2);
        // Compute (1 AND (NOT 1)) = 0
        LWECiphertext ctAND2 = cc.EvalBinGate(AND, ct2Not, ct1);
        // Compute OR of the result in ctAND1 and ctAND2
        LWECiphertext ctResult = cc.EvalBinGate(OR, ctAND1, ctAND2);

        // Sample Program: Step 5: Decryption
        long result = cc.Decrypt(sk, ctResult);
        System.out.println("Result of encrypted computation of (1 AND 1) OR (1 AND (NOT 1)) = " + result);
        return result;
    }

    @Test
    public void booleanGinx() {
        assertEquals(1, run(STD128, GINX));
    }
}
