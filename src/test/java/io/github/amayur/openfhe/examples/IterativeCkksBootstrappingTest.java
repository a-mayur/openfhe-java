package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.amayur.openfhe.*;
import java.util.Arrays;
import java.util.Random;
import org.junit.jupiter.api.Test;

// port of openfhe-python examples/pke/iterative-ckks-bootstrapping.py
public class IterativeCkksBootstrappingTest {
    static double calculateApproximationError(Complex[] result, Complex[] expectedResult) {
        if (result.length != expectedResult.length)
            throw new IllegalArgumentException("Cannot compare vectors with different numbers of elements");
        double maxError = 0;
        for (int i = 0; i < result.length; i++)
            maxError = Math.max(maxError, Math.abs(result[i].real() - expectedResult[i].real()));
        return Math.abs(Math.log(maxError) / Math.log(2));
    }

    static CCParamsCKKSRNS parameters(SecretKeyDist secretKeyDist) {
        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetSecretKeyDist(secretKeyDist);
        parameters.SetSecurityLevel(SecurityLevel.HEStd_NotSet);
        parameters.SetRingDim(1 << 12);
        ScalingTechnique rescaleTech;
        int dcrtBits, firstMod;
        if (get_native_int() == 128) {
            rescaleTech = ScalingTechnique.FIXEDAUTO;
            dcrtBits = 78;
            firstMod = 89;
        } else {
            rescaleTech = ScalingTechnique.FLEXIBLEAUTO;
            dcrtBits = 59;
            firstMod = 60;
        }
        parameters.SetScalingModSize(dcrtBits);
        parameters.SetScalingTechnique(rescaleTech);
        parameters.SetFirstModSize(firstMod);
        return parameters;
    }

    static CryptoContext context(CCParamsCKKSRNS parameters) {
        CryptoContext cryptocontext = GenCryptoContext(parameters);
        cryptocontext.Enable(PKESchemeFeature.PKE);
        cryptocontext.Enable(PKESchemeFeature.KEYSWITCH);
        cryptocontext.Enable(PKESchemeFeature.LEVELEDSHE);
        cryptocontext.Enable(PKESchemeFeature.ADVANCEDSHE);
        cryptocontext.Enable(PKESchemeFeature.FHE);
        System.out.println("CKKS is using ring dimension " + cryptocontext.GetRingDimension() + "\n\n");
        return cryptocontext;
    }

    @Test
    public void iterativeBootstrapExample() {
        SecretKeyDist secretKeyDist = SecretKeyDist.UNIFORM_TERNARY;
        CCParamsCKKSRNS parameters = parameters(secretKeyDist);
        int numIterations = 2;
        int[] levelBudget = {3, 3};
        int[] bsgsDim = {0, 0};
        int depth = 10 + FHECKKSRNS.GetBootstrapDepth(levelBudget, secretKeyDist) + (numIterations - 1);
        parameters.SetMultiplicativeDepth(depth);
        CryptoContext cryptocontext = context(parameters);

        int numSlots = 8;
        cryptocontext.EvalBootstrapSetup(levelBudget, bsgsDim, numSlots);
        KeyPair keyPair = cryptocontext.KeyGen();
        cryptocontext.EvalMultKeyGen(keyPair.secretKey());
        cryptocontext.EvalBootstrapKeyGen(keyPair.secretKey(), numSlots);

        Random random = new Random(1);
        double[] x = new double[numSlots];
        for (int i = 0; i < numSlots; i++) x[i] = random.nextDouble();

        // We specify the number of slots as numSlots to achieve a performance improvement, and start
        // with a depleted ciphertext that has used up all of its levels.
        Plaintext ptxt = cryptocontext.MakeCKKSPackedPlaintext(x, 1, depth - 1, null, numSlots);
        ptxt.SetLength(numSlots);
        System.out.println("Input: " + ptxt);
        Ciphertext ciph = cryptocontext.Encrypt(keyPair.publicKey(), ptxt);

        Ciphertext ciphertextAfter = cryptocontext.EvalBootstrap(ciph);
        Plaintext result = cryptocontext.Decrypt(ciphertextAfter, keyPair.secretKey());
        result.SetLength(numSlots);
        int precision = (int) Math.floor(calculateApproximationError(result.GetCKKSPackedValue(), ptxt.GetCKKSPackedValue()));
        System.out.println("Bootstrapping precision after 1 iteration: " + precision + " bits\n");

        precision = 17;
        System.out.println("Precision input to algorithm: " + precision + "\n");
        Ciphertext ciphertextTwoIterations = cryptocontext.EvalBootstrap(ciph, numIterations, precision);
        Plaintext resultTwoIterations = cryptocontext.Decrypt(ciphertextTwoIterations, keyPair.secretKey());
        resultTwoIterations.SetLength(numSlots);
        Complex[] actualResult = resultTwoIterations.GetCKKSPackedValue();
        System.out.println("Output after two interations of bootstrapping: " + Arrays.toString(actualResult) + "\n");
        double precisionMultipleIterations = calculateApproximationError(actualResult, ptxt.GetCKKSPackedValue());
        System.out.println("Bootstrapping precision after 2 iterations: " + precisionMultipleIterations + " bits\n");
        System.out.println("Number of levels remaining after 2 bootstrappings: " + (depth - ciphertextTwoIterations.GetLevel()) + "\n");
        assertTrue(precisionMultipleIterations > precision - 5, "second iteration must improve precision");
    }

    @Test
    public void iterativeBootstrapStcExample() {
        SecretKeyDist secretKeyDist = SecretKeyDist.UNIFORM_TERNARY;
        CCParamsCKKSRNS parameters = parameters(secretKeyDist);
        int numIterations = 2;
        int[] levelBudget = {3, 3};
        int[] bsgsDim = {0, 0};
        int levelsAvailableAfterBootstrap = 10 + levelBudget[1];
        int depth = levelsAvailableAfterBootstrap + FHECKKSRNS.GetBootstrapDepth(9, levelBudget, secretKeyDist);
        parameters.SetMultiplicativeDepth(depth);
        CryptoContext cryptocontext = context(parameters);

        int numSlots = 8;
        cryptocontext.EvalBootstrapSetup(levelBudget, bsgsDim, numSlots, 0, true, true);
        KeyPair keyPair = cryptocontext.KeyGen();
        cryptocontext.EvalMultKeyGen(keyPair.secretKey());
        cryptocontext.EvalBootstrapKeyGen(keyPair.secretKey(), numSlots);

        Random random = new Random(2);
        double[] x = new double[numSlots];
        for (int i = 0; i < numSlots; i++) x[i] = 2 * random.nextDouble();

        Plaintext ptxt = cryptocontext.MakeCKKSPackedPlaintext(x, 1, depth - 1 - levelBudget[1], null, numSlots);
        ptxt.SetLength(numSlots);
        System.out.println("Input: " + ptxt);
        Ciphertext ciph = cryptocontext.Encrypt(keyPair.publicKey(), ptxt);

        Ciphertext ciphertextAfter = cryptocontext.EvalBootstrap(ciph);
        Plaintext result = cryptocontext.Decrypt(ciphertextAfter, keyPair.secretKey());
        result.SetLength(numSlots);
        int precision = (int) Math.floor(calculateApproximationError(result.GetCKKSPackedValue(), ptxt.GetCKKSPackedValue()));
        System.out.println("Bootstrapping precision after 1 iteration: " + precision + " bits\n");

        precision -= 5;
        System.out.println("Precision input to algorithm: " + precision + "\n");
        Ciphertext ciphertextTwoIterations = cryptocontext.EvalBootstrap(ciph, numIterations, precision);
        Plaintext resultTwoIterations = cryptocontext.Decrypt(ciphertextTwoIterations, keyPair.secretKey());
        resultTwoIterations.SetLength(numSlots);
        Complex[] actualResult = resultTwoIterations.GetCKKSPackedValue();
        System.out.println("Output after two interations of bootstrapping: " + Arrays.toString(actualResult) + "\n");
        double precisionMultipleIterations = calculateApproximationError(actualResult, ptxt.GetCKKSPackedValue());
        System.out.println("Bootstrapping precision after 2 iterations: " + precisionMultipleIterations + " bits\n");
        System.out.println("Number of levels remaining after 2 bootstrappings: "
                + (depth - ciphertextTwoIterations.GetLevel() - ciphertextTwoIterations.GetNoiseScaleDeg() - 1) + "\n\n");

        cryptocontext.SetCKKSBootCorrectionFactor(cryptocontext.GetCKKSBootCorrectionFactor() - 5);
        System.out.println("Correction factor used: " + cryptocontext.GetCKKSBootCorrectionFactor());
        ciphertextAfter = cryptocontext.EvalBootstrap(ciph);
        result = cryptocontext.Decrypt(keyPair.secretKey(), ciphertextAfter);
        result.SetLength(numSlots);
        precision = (int) Math.floor(calculateApproximationError(result.GetCKKSPackedValue(), ptxt.GetCKKSPackedValue()));
        System.out.println("Bootstrapping precision after 1 iteration: " + precision + "\n\n");

        precision -= 5;
        System.out.println("Precision input to 2nd iteration: " + precision + "\n");
        ciphertextTwoIterations = cryptocontext.EvalBootstrap(ciph, numIterations, precision);
        resultTwoIterations = cryptocontext.Decrypt(keyPair.secretKey(), ciphertextTwoIterations);
        resultTwoIterations.SetLength(numSlots);
        actualResult = resultTwoIterations.GetCKKSPackedValue();
        System.out.println("Output after two iterations of bootstrapping: " + Arrays.toString(actualResult) + "\n");
        precisionMultipleIterations = calculateApproximationError(actualResult, ptxt.GetCKKSPackedValue());
        System.out.println("Bootstrapping precision after 2 iterations: " + precisionMultipleIterations + "\n");
        System.out.println("Number of levels remaining after 2 bootstrappings: "
                + (depth - ciphertextTwoIterations.GetLevel() - (ciphertextTwoIterations.GetNoiseScaleDeg() - 1)) + "\n\n");
        assertTrue(precisionMultipleIterations > precision, "second iteration must improve precision");
    }
}
