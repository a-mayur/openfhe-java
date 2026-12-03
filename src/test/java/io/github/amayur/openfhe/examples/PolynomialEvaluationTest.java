package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static io.github.amayur.openfhe.examples.SimpleRealNumbersTest.assertClose;

import io.github.amayur.openfhe.*;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

// port of openfhe-python examples/pke/polynomial-evaluation.py
public class PolynomialEvaluationTest {
    @Test
    public void polynomialEvaluation() {
        System.out.println("\n======EXAMPLE FOR EVALPOLY========\n");
        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetMultiplicativeDepth(6);
        parameters.SetScalingModSize(50);

        CryptoContext cc = GenCryptoContext(parameters);
        cc.Enable(PKESchemeFeature.PKE);
        cc.Enable(PKESchemeFeature.KEYSWITCH);
        cc.Enable(PKESchemeFeature.LEVELEDSHE);
        cc.Enable(PKESchemeFeature.ADVANCEDSHE);

        Complex[] input = {new Complex(0.5, 0), new Complex(0.7, 0), new Complex(0.9, 0), new Complex(0.95, 0), new Complex(0.93, 0)};
        int encodedLength = input.length;
        double[] coefficients1 = {0.15, 0.75, 0, 1.25, 0, 0, 1, 0, 1, 2, 0, 1, 0, 0, 0, 0, 1};
        double[] coefficients2 = {1, 2, 3, 4, 5, -1, -2, -3, -4, -5,
                0.1, 0.2, 0.3, 0.4, 0.5, -0.1, -0.2, -0.3, -0.4, -0.5,
                0.1, 0.2, 0.3, 0.4, 0.5, -0.1, -0.2, -0.3, -0.4, -0.5};
        Plaintext plaintext1 = cc.MakeCKKSPackedPlaintext(input);

        KeyPair keyPair = cc.KeyGen();
        System.out.println("Generating evaluation key for homomorphic multiplication...");
        cc.EvalMultKeyGen(keyPair.secretKey());
        System.out.println("Completed.\n");

        Ciphertext ciphertext1 = cc.Encrypt(keyPair.publicKey(), plaintext1);

        long t = System.nanoTime();
        Ciphertext result = cc.EvalPoly(ciphertext1, coefficients1);
        double timeEvalPoly1 = (System.nanoTime() - t) / 1e6;
        t = System.nanoTime();
        Ciphertext result2 = cc.EvalPoly(ciphertext1, coefficients2);
        double timeEvalPoly2 = (System.nanoTime() - t) / 1e6;

        Plaintext plaintextDec = cc.Decrypt(result, keyPair.secretKey());
        plaintextDec.SetLength(encodedLength);
        Plaintext plaintextDec2 = cc.Decrypt(result2, keyPair.secretKey());
        plaintextDec2.SetLength(encodedLength);

        System.out.println("\n Original Plaintext #1: \n");
        System.out.println(plaintext1);
        System.out.println("\n Result of evaluating a polynomial with coefficients " + Arrays.toString(coefficients1) + ": \n");
        System.out.println(plaintextDec);
        System.out.println("\n Expected result: (0.70519107, 1.38285078, 3.97211180, 5.60215665, 4.86357575) \n");
        System.out.println("\n Evaluation time: " + timeEvalPoly1 + " ms \n");
        System.out.println("\n Result of evaluating a polynomial with coefficients " + Arrays.toString(coefficients2) + ": \n");
        System.out.println(plaintextDec2);
        System.out.println("\n Expected result: (3.4515092326, 5.3752765397, 4.8993108833, 3.2495023573, 4.0485229982) \n");
        System.out.println("\n Evaluation time: " + timeEvalPoly2 + " ms \n");

        assertClose(new double[] {0.70519107, 1.38285078, 3.97211180, 5.60215665, 4.86357575},
                plaintextDec.GetRealPackedValue(), 1e-5);
        assertClose(new double[] {3.4515092326, 5.3752765397, 4.8993108833, 3.2495023573, 4.0485229982},
                plaintextDec2.GetRealPackedValue(), 1e-5);
    }
}
