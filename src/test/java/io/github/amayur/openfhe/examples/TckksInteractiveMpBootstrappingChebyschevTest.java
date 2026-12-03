package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.amayur.openfhe.*;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

// port of openfhe-python examples/pke/tckks-interactive-mp-bootstrapping-Chebyschev.py
public class TckksInteractiveMpBootstrappingChebyschevTest {
    static boolean checkApproximateEquality(Complex[] a, Complex[] b, int vectorSize, double epsilon) {
        boolean[] tmp = new boolean[vectorSize];
        boolean allTrue = true;
        for (int i = 0; i < vectorSize; i++) {
            tmp[i] = Math.abs(a[i].real() - b[i].real()) <= epsilon;
            allTrue &= tmp[i];
        }
        if (!allTrue) {
            System.out.println("IntMPBoot - Ctxt Chebyshev Failed:");
            System.out.println("- is diff <= eps?: " + Arrays.toString(tmp));
        } else {
            System.out.println("SUCCESSFUL Bootstrapping!");
        }
        return allTrue;
    }

    @ParameterizedTest
    @EnumSource(value = ScalingTechnique.class, names = {"FIXEDMANUAL", "FIXEDAUTO", "FLEXIBLEAUTO", "FLEXIBLEAUTOEXT"})
    public void tckksCollectiveBoot(ScalingTechnique scaleTech) {
        assumeTrue(get_native_int() != 128 || scaleTech == FIXEDMANUAL || scaleTech == FIXEDAUTO,
                "FLEXIBLEAUTO and FLEXIBLEAUTOEXT are not supported for 128-bit CKKS");
        System.out.println("Interactive (3P) Bootstrapping Ciphertext [Chebyshev] (TCKKS) started ...");

        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        SecretKeyDist secretKeyDist = UNIFORM_TERNARY;
        parameters.SetSecretKeyDist(secretKeyDist);
        parameters.SetSecurityLevel(HEStd_128_classic);
        int dcrtBits = 50;
        int firstMod = 60;
        parameters.SetScalingModSize(dcrtBits);
        parameters.SetScalingTechnique(scaleTech);
        parameters.SetFirstModSize(firstMod);
        int multiplicativeDepth = 10;
        parameters.SetMultiplicativeDepth(multiplicativeDepth);
        parameters.SetKeySwitchTechnique(HYBRID);
        int batchSize = 16;
        parameters.SetBatchSize(batchSize);
        CompressionLevel compressionLevel = CompressionLevel.COMPACT; // or CompressionLevel.SLACK
        parameters.SetInteractiveBootCompressionLevel(compressionLevel);

        CryptoContext cryptoContext = GenCryptoContext(parameters);
        cryptoContext.Enable(PKE);
        cryptoContext.Enable(KEYSWITCH);
        cryptoContext.Enable(LEVELEDSHE);
        cryptoContext.Enable(ADVANCEDSHE);
        cryptoContext.Enable(MULTIPARTY);

        int ringDim = cryptoContext.GetRingDimension();
        int maxNumSlots = ringDim / 2;
        System.out.println("TCKKS scheme is using ring dimension " + ringDim);
        System.out.println("TCKKS scheme number of slots         " + batchSize);
        System.out.println("TCKKS scheme max number of slots     " + maxNumSlots);
        System.out.println("TCKKS example with Scaling Technique " + scaleTech);

        int numParties = 3;
        System.out.println("\n===========================IntMPBoot protocol parameters===========================\n");
        System.out.println("number of parties: " + numParties + "\n");
        System.out.println("===============================================================\n");

        // Round 1 (party A)
        KeyPair kp1 = cryptoContext.KeyGen();
        // Generate evalmult key part for A
        EvalKey evalMultKey = cryptoContext.KeySwitchGen(kp1.secretKey(), kp1.secretKey());
        // Generate evalsum key part for A
        cryptoContext.EvalSumKeyGen(kp1.secretKey());
        EvalKeyMap evalSumKeys = cryptoContext.GetEvalSumKeyMap(kp1.secretKey().GetKeyTag());

        // Round 2 (party B)
        KeyPair kp2 = cryptoContext.MultipartyKeyGen(kp1.publicKey());
        EvalKey evalMultKey2 = cryptoContext.MultiKeySwitchGen(kp2.secretKey(), kp2.secretKey(), evalMultKey);
        EvalKey evalMultAB = cryptoContext.MultiAddEvalKeys(evalMultKey, evalMultKey2, kp2.publicKey().GetKeyTag());
        EvalKey evalMultBAB = cryptoContext.MultiMultEvalKey(kp2.secretKey(), evalMultAB, kp2.publicKey().GetKeyTag());
        EvalKeyMap evalSumKeysB = cryptoContext.MultiEvalSumKeyGen(kp2.secretKey(), evalSumKeys, kp2.publicKey().GetKeyTag());
        EvalKeyMap evalSumKeysJoin = cryptoContext.MultiAddEvalSumKeys(evalSumKeys, evalSumKeysB, kp2.publicKey().GetKeyTag());
        CryptoContext.InsertEvalSumKey(evalSumKeysJoin);
        EvalKey evalMultAAB = cryptoContext.MultiMultEvalKey(kp1.secretKey(), evalMultAB, kp2.publicKey().GetKeyTag());
        EvalKey evalMultFinal = cryptoContext.MultiAddEvalMultKeys(evalMultAAB, evalMultBAB, evalMultAB.GetKeyTag());
        CryptoContext.InsertEvalMultKey(List.of(evalMultFinal));

        // Round 3 (party C)
        KeyPair kp3 = cryptoContext.MultipartyKeyGen(kp2.publicKey());
        EvalKey evalMultKey3 = cryptoContext.MultiKeySwitchGen(kp3.secretKey(), kp3.secretKey(), evalMultKey);
        EvalKey evalMultABC = cryptoContext.MultiAddEvalKeys(evalMultAB, evalMultKey3, kp3.publicKey().GetKeyTag());
        EvalKey evalMultBABC = cryptoContext.MultiMultEvalKey(kp2.secretKey(), evalMultABC, kp3.publicKey().GetKeyTag());
        EvalKey evalMultAABC = cryptoContext.MultiMultEvalKey(kp1.secretKey(), evalMultABC, kp3.publicKey().GetKeyTag());
        EvalKey evalMultCABC = cryptoContext.MultiMultEvalKey(kp3.secretKey(), evalMultABC, kp3.publicKey().GetKeyTag());
        EvalKey evalMultABABC = cryptoContext.MultiAddEvalMultKeys(evalMultBABC, evalMultAABC, evalMultBABC.GetKeyTag());
        EvalKey evalMultFinal2 = cryptoContext.MultiAddEvalMultKeys(evalMultABABC, evalMultCABC, evalMultCABC.GetKeyTag());
        CryptoContext.InsertEvalMultKey(List.of(evalMultFinal2));

        assertTrue(kp1.good(), "Key generation failed!");
        assertTrue(kp2.good(), "Key generation failed!");
        assertTrue(kp3.good(), "Key generation failed!");

        double[] input = {-4.0, -3.0, -2.0, -1.0, 0.0, 1.0, 2.0, 3.0, 4.0};
        double[] coefficients = {1.0, 0.558971, 0.0, -0.0943712, 0.0, 0.0215023, 0.0, -0.00505348, 0.0, 0.00119324,
                0.0, -0.000281928, 0.0, 0.0000664347, 0.0, -0.0000148709};
        double a = -4;
        double b = 4;

        Plaintext pt1 = cryptoContext.MakeCKKSPackedPlaintext(input);
        int encodedLength = input.length;
        Ciphertext ct1 = cryptoContext.Encrypt(kp3.publicKey(), pt1);
        ct1 = cryptoContext.EvalChebyshevSeries(ct1, coefficients, a, b);

        // INTERACTIVE BOOTSTRAPPING
        ct1 = cryptoContext.IntMPBootAdjustScale(ct1);
        // Leading party (P0) generates a Common Random Poly (crp) at max coefficient modulus (QNumPrime).
        Ciphertext crp = cryptoContext.IntMPBootRandomElementGen(kp3.publicKey());
        // Each party generates its own shares: maskedDecryptionShare and reEncryptionShare
        // Make a copy of input ciphertext and remove the first element (c0), we only
        // c1 for IntMPBootDecrypt
        Ciphertext c1 = ct1.Clone();
        c1.RemoveElement(0);
        List<Ciphertext> sharesPair0 = cryptoContext.IntMPBootDecrypt(kp1.secretKey(), c1, crp);
        List<Ciphertext> sharesPair1 = cryptoContext.IntMPBootDecrypt(kp2.secretKey(), c1, crp);
        List<Ciphertext> sharesPair2 = cryptoContext.IntMPBootDecrypt(kp3.secretKey(), c1, crp);
        List<List<Ciphertext>> sharesPairVec = List.of(sharesPair0, sharesPair1, sharesPair2);

        // Party B finalizes the protocol by aggregating the shares and reEncrypting the results
        List<Ciphertext> aggregatedSharesPair = cryptoContext.IntMPBootAdd(sharesPairVec);
        Ciphertext ciphertextOutput = cryptoContext.IntMPBootEncrypt(kp3.publicKey(), aggregatedSharesPair, crp, ct1);

        // INTERACTIVE BOOTSTRAPPING ENDS
        // distributed decryption
        List<Ciphertext> ciphertextPartial1 = cryptoContext.MultipartyDecryptMain(List.of(ciphertextOutput), kp1.secretKey());
        List<Ciphertext> ciphertextPartial2 = cryptoContext.MultipartyDecryptMain(List.of(ciphertextOutput), kp2.secretKey());
        List<Ciphertext> ciphertextPartial3 = cryptoContext.MultipartyDecryptLead(List.of(ciphertextOutput), kp3.secretKey());
        List<Ciphertext> partialCiphertextVec = List.of(ciphertextPartial1.get(0), ciphertextPartial2.get(0), ciphertextPartial3.get(0));

        Plaintext plaintextMultiparty = cryptoContext.MultipartyDecryptFusion(partialCiphertextVec);
        plaintextMultiparty.SetLength(encodedLength);

        // Ground truth result
        double[] result = {0.0179885, 0.0474289, 0.119205, 0.268936, 0.5, 0.731064, 0.880795, 0.952571, 0.982011};
        Plaintext plaintextResult = cryptoContext.MakeCKKSPackedPlaintext(result);
        System.out.println("Ground Truth:");
        System.out.println("\t " + Arrays.toString(plaintextResult.GetCKKSPackedValue()));
        System.out.println("Computed Result:");
        System.out.println("\t " + Arrays.toString(plaintextMultiparty.GetCKKSPackedValue()));
        assertTrue(checkApproximateEquality(plaintextResult.GetCKKSPackedValue(), plaintextMultiparty.GetCKKSPackedValue(),
                encodedLength, 0.0001));
        System.out.println("\n============================ INTERACTIVE DECRYPTION ENDED ============================");
        System.out.println("\nTCKKSCollectiveBoot FHE example with rescaling technique: " + scaleTech + " Completed!");
    }
}
