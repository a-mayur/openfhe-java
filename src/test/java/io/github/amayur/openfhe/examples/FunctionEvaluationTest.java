package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static io.github.amayur.openfhe.examples.SimpleRealNumbersTest.assertClose;
import static org.junit.jupiter.api.Assertions.assertEquals;

import io.github.amayur.openfhe.*;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

// port of openfhe-python examples/pke/function-evaluation.py
public class FunctionEvaluationTest {
    static CryptoContext context(int scalingModSize, int firstModSize, int multDepth) {
        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        // We set a smaller ring dimension to improve performance for this example.
        // In production environments, the security level should be set to
        // HEStd_128_classic, HEStd_192_classic, or HEStd_256_classic for 128-bit, 192-bit,
        // or 256-bit security, respectively.
        parameters.SetSecurityLevel(SecurityLevel.HEStd_NotSet);
        parameters.SetRingDim(1 << 10);
        parameters.SetScalingModSize(scalingModSize);
        parameters.SetFirstModSize(firstModSize);
        parameters.SetMultiplicativeDepth(multDepth);
        CryptoContext cc = GenCryptoContext(parameters);
        cc.Enable(PKESchemeFeature.PKE);
        cc.Enable(PKESchemeFeature.KEYSWITCH);
        cc.Enable(PKESchemeFeature.LEVELEDSHE);
        cc.Enable(PKESchemeFeature.ADVANCEDSHE);
        return cc;
    }

    @Test
    public void evalLogisticExample() {
        System.out.println("--------------------------------- EVAL LOGISTIC FUNCTION ---------------------------------\n");
        // Choosing a higher degree yields better precision, but a longer runtime.
        int polyDegree = 16;
        // The multiplicative depth depends on the polynomial degree.
        CryptoContext cc = context(59, 60, 6);

        KeyPair keyPair = cc.KeyGen();
        // We need to generate mult keys to run Chebyshev approximations.
        cc.EvalMultKeyGen(keyPair.secretKey());

        double[] input = {-4, -3, -2, -1, 0, 1, 2, 3, 4};
        int encodedLength = input.length;
        Plaintext plaintext = cc.MakeCKKSPackedPlaintext(input);
        Ciphertext ciphertext = cc.Encrypt(keyPair.publicKey(), plaintext);

        double lowerBound = -4;
        double upperBound = 4;
        Ciphertext result = cc.EvalLogistic(ciphertext, lowerBound, upperBound, polyDegree);

        Plaintext plaintextDec = cc.Decrypt(result, keyPair.secretKey());
        plaintextDec.SetLength(encodedLength);
        double[] expectedOutput = {0.0179885, 0.0474289, 0.119205, 0.268936, 0.5, 0.731064, 0.880795, 0.952571, 0.982011};
        System.out.println("Expected output\n\t " + Arrays.toString(expectedOutput) + "\n");
        System.out.println("Actual output\n\t " + Arrays.toString(plaintextDec.GetCKKSPackedValue()) + "\n");
        assertClose(expectedOutput, plaintextDec.GetRealPackedValue(), 1e-3);
    }

    @Test
    public void evalFunctionExample() {
        System.out.println("--------------------------------- EVAL SQUARE ROOT FUNCTION ---------------------------------\n");
        boolean wide = get_native_int() == 128;
        // Choosing a higher degree yields better precision, but a longer runtime.
        int polyDegree = 50;
        // The multiplicative depth depends on the polynomial degree.
        CryptoContext cc = context(wide ? 78 : 50, wide ? 89 : 60, 7);

        KeyPair keyPair = cc.KeyGen();
        cc.EvalMultKeyGen(keyPair.secretKey());

        double[] input = {1, 2, 3, 4, 5, 6, 7, 8, 9};
        int encodedLength = input.length;
        Plaintext plaintext = cc.MakeCKKSPackedPlaintext(input);
        Ciphertext ciphertext = cc.Encrypt(keyPair.publicKey(), plaintext);

        double lowerBound = 0;
        double upperBound = 10;
        // We can input any lambda function, which inputs a double and returns a double.
        Ciphertext result = cc.EvalChebyshevFunction(Math::sqrt, ciphertext, lowerBound, upperBound, polyDegree);

        Plaintext plaintextDec = cc.Decrypt(result, keyPair.secretKey());
        plaintextDec.SetLength(encodedLength);
        double[] expectedOutput = {1, 1.414213, 1.732050, 2, 2.236067, 2.449489, 2.645751, 2.828427, 3};
        System.out.println("Expected output\n\t " + Arrays.toString(expectedOutput) + "\n");

        double[] ptxtApprox = EvalChebyshevFunctionPtxt(x -> Math.sqrt(x), input, lowerBound, upperBound, polyDegree);
        System.out.println("Cleartext output\n\t " + Arrays.toString(ptxtApprox) + "\n");
        System.out.println("Actual output\n\t " + Arrays.toString(plaintextDec.GetCKKSPackedValue()) + "\n");

        assertClose(expectedOutput, plaintextDec.GetRealPackedValue(), 1e-3);
        assertClose(expectedOutput, ptxtApprox, 1e-3);
        assertEquals(polyDegree + 1, EvalChebyshevCoefficients(Math::sqrt, lowerBound, upperBound, polyDegree).length);
    }
}
