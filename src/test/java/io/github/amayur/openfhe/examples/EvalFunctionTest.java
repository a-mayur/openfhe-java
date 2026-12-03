package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static org.junit.jupiter.api.Assertions.assertEquals;

import io.github.amayur.openfhe.*;
import org.junit.jupiter.api.Test;

// port of openfhe-python examples/binfhe/eval-function.py
public class EvalFunctionTest {
    // f(x) = x^3 % p
    static long fp(long m, long p1) {
        if (m < p1) return (m * m * m) % p1;
        return ((m - p1 / 2) * (m - p1 / 2) * (m - p1 / 2)) % p1;
    }

    @Test
    public void evalFunction() {
        // Sample Program: Step 1: Set CryptoContext
        BinFHEContext cc = new BinFHEContext();
        cc.GenerateBinFHEContext(STD128, true, 12);

        // Sample Program: Step 2: Key Generation
        LWEPrivateKey sk = cc.KeyGen();
        System.out.println("Generating the bootstrapping keys...");
        cc.BTKeyGen(sk);
        System.out.println("Completed the key generation.");

        // Sample Program: Step 3: Create the to-be-evaluated function and obtain its corresponding LUT
        long p = cc.GetMaxPlaintextSpace(); // Obtain the maximum plaintext space
        long[] lut = cc.GenerateLUTviaFunction(EvalFunctionTest::fp, p);

        // Sample Program: Step 4: evaluate f(x) homomorphically and decrypt
        // Note that we check for all the possible plaintexts.
        for (long i = 0; i < p; i++) {
            LWECiphertext ct1 = cc.Encrypt(sk, i % p, BINFHE_OUTPUT.LARGE_DIM, p);
            LWECiphertext ctCube = cc.EvalFunc(ct1, lut);
            long result = cc.Decrypt(sk, ctCube, p);
            System.out.println("input :" + i + ", expected :" + fp(i, p) + ", evaluated: " + result);
            assertEquals(fp(i, p), result);
        }
    }
}
