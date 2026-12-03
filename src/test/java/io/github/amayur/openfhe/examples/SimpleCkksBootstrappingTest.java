package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static io.github.amayur.openfhe.examples.SimpleRealNumbersTest.assertClose;
import static org.junit.jupiter.api.Assertions.assertEquals;

import io.github.amayur.openfhe.*;
import org.junit.jupiter.api.Test;

// port of openfhe-python examples/pke/simple-ckks-bootstrapping.py
public class SimpleCkksBootstrappingTest {
    static CCParamsCKKSRNS parameters(SecretKeyDist secretKeyDist) {
        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        // A. Specify main parameters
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
        return cryptocontext;
    }

    @Test
    public void simpleBootstrapExample() {
        SecretKeyDist secretKeyDist = SecretKeyDist.UNIFORM_TERNARY;
        CCParamsCKKSRNS parameters = parameters(secretKeyDist);
        int[] levelBudget = {4, 4};
        int levelsAvailableAfterBootstrap = 10;
        int depth = levelsAvailableAfterBootstrap + FHECKKSRNS.GetBootstrapDepth(levelBudget, secretKeyDist);
        parameters.SetMultiplicativeDepth(depth);
        CryptoContext cryptocontext = context(parameters);

        int ringDim = cryptocontext.GetRingDimension();
        // This is the maximum number of slots that can be used for full packing.
        int numSlots = ringDim / 2;
        System.out.println("CKKS is using ring dimension " + ringDim);

        cryptocontext.EvalBootstrapSetup(levelBudget);
        KeyPair keyPair = cryptocontext.KeyGen();
        cryptocontext.EvalMultKeyGen(keyPair.secretKey());
        cryptocontext.EvalBootstrapKeyGen(keyPair.secretKey(), numSlots);

        double[] x = {0.25, 0.5, 0.75, 1.0, 2.0, 3.0, 4.0, 5.0};
        int encodedLength = x.length;
        // We start with a depleted ciphertext that has used up all of its levels.
        Plaintext ptxt = cryptocontext.MakeCKKSPackedPlaintext(x, 1, depth - 1);
        ptxt.SetLength(encodedLength);
        System.out.println("Input: " + ptxt);

        Ciphertext ciph = cryptocontext.Encrypt(keyPair.publicKey(), ptxt);
        System.out.println("Initial number of levels remaining: " + (depth - ciph.GetLevel()));

        // Perform the bootstrapping operation. The goal is to increase the number of levels remaining
        // for HE computation.
        Ciphertext ciphertextAfter = cryptocontext.EvalBootstrap(ciph);
        long levelsAfter = depth - ciphertextAfter.GetLevel() - (ciphertextAfter.GetNoiseScaleDeg() - 1);
        System.out.println("Number of levels remaining after bootstrapping: " + levelsAfter);
        assertEquals(levelsAvailableAfterBootstrap, levelsAfter);

        Plaintext result = cryptocontext.Decrypt(ciphertextAfter, keyPair.secretKey());
        result.SetLength(encodedLength);
        System.out.println("Output after bootstrapping: " + result);
        assertClose(x, result.GetRealPackedValue(), 1e-2);
    }

    @Test
    public void simpleBootstrapStcExample() {
        SecretKeyDist secretKeyDist = SecretKeyDist.UNIFORM_TERNARY;
        CCParamsCKKSRNS parameters = parameters(secretKeyDist);
        int[] levelBudget = {4, 4};
        // StC first: the SlotsToCoeffs levels are consumed before the bootstrap, so they are added here
        int levelsAvailableAfterBootstrap = 10 + levelBudget[1];
        int depth = levelsAvailableAfterBootstrap + FHECKKSRNS.GetBootstrapDepth(new int[] {levelBudget[0], 0}, secretKeyDist);
        parameters.SetMultiplicativeDepth(depth);
        CryptoContext cryptocontext = context(parameters);

        int ringDim = cryptocontext.GetRingDimension();
        int numSlots = ringDim / 2;
        System.out.println("CKKS is using ring dimension " + ringDim);

        cryptocontext.EvalBootstrapSetup(levelBudget, new int[] {0, 0}, numSlots, 0, true, true);
        KeyPair keyPair = cryptocontext.KeyGen();
        cryptocontext.EvalMultKeyGen(keyPair.secretKey());
        cryptocontext.EvalBootstrapKeyGen(keyPair.secretKey(), numSlots);

        double[] x = {0.25, 0.5, 0.75, 1.0, 2.0, 3.0, 4.0, 5.0};
        int encodedLength = x.length;
        Plaintext ptxt = cryptocontext.MakeCKKSPackedPlaintext(x, 1, depth - 1 - levelBudget[1], null, numSlots);
        ptxt.SetLength(encodedLength);
        System.out.println("Input: " + ptxt);

        Ciphertext ciph = cryptocontext.Encrypt(keyPair.publicKey(), ptxt);
        System.out.println("Initial number of levels remaining: " + (depth - ciph.GetLevel()));

        Ciphertext ciphertextAfter = cryptocontext.EvalBootstrap(ciph);
        System.out.println("Number of levels remaining after bootstrapping: "
                + (depth - ciphertextAfter.GetLevel() - (ciphertextAfter.GetNoiseScaleDeg() - 1)));

        Plaintext result = cryptocontext.Decrypt(ciphertextAfter, keyPair.secretKey());
        result.SetLength(encodedLength);
        System.out.println("Output after bootstrapping: " + result);
        assertClose(x, result.GetRealPackedValue(), 1e-2);
    }
}
