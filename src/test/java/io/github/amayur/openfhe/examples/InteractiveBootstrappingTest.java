package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static io.github.amayur.openfhe.examples.SimpleRealNumbersTest.assertClose;

import io.github.amayur.openfhe.*;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

// port of openfhe-python examples/pke/interactive-bootstrapping.py
public class InteractiveBootstrappingTest {
    static Plaintext jointDecrypt(CryptoContext cc, Ciphertext ct, KeyPair kp1, KeyPair kp2) {
        List<Ciphertext> ciphertextPartial1 = cc.MultipartyDecryptLead(List.of(ct), kp1.secretKey());
        List<Ciphertext> ciphertextPartial2 = cc.MultipartyDecryptMain(List.of(ct), kp2.secretKey());
        return cc.MultipartyDecryptFusion(List.of(ciphertextPartial1.get(0), ciphertextPartial2.get(0)));
    }

    // two-party interactive bootstrapping: the server holds kp1, the client kp2
    static Ciphertext interactiveBootstrap(CryptoContext cc, Ciphertext ciphertext1, KeyPair kp1, KeyPair kp2) {
        ciphertext1 = cc.IntBootAdjustScale(ciphertext1);
        System.out.println("IntBootAdjustScale Succeeded");

        Ciphertext ciphertextOutput1 = cc.IntBootDecrypt(kp1.secretKey(), ciphertext1);
        System.out.println("IntBootDecrypt on Server Succeeded");

        Ciphertext ciphertext2 = ciphertext1.Clone();
        ciphertext2.SetElements(List.of(ciphertext2.GetElements().get(1)));
        Ciphertext ciphertextOutput2 = cc.IntBootDecrypt(kp2.secretKey(), ciphertext2);
        System.out.println("IntBootDecrypt on Client Succeeded");
        ciphertextOutput2 = cc.IntBootEncrypt(kp2.publicKey(), ciphertextOutput2);
        System.out.println("IntBootEncrypt on Client Succeeded");

        Ciphertext ciphertextOutput = cc.IntBootAdd(ciphertextOutput2, ciphertextOutput1);
        System.out.println("IntBootAdd on Server Succeeded");
        return ciphertextOutput;
    }

    @Test
    public void thresholdFHE() {
        ScalingTechnique scaleTech = FLEXIBLEAUTO;
        System.out.println("Threshold FHE example with Scaling Technique " + scaleTech);
        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        int depth = 7;
        parameters.SetMultiplicativeDepth(depth);
        parameters.SetScalingModSize(50);
        parameters.SetBatchSize(16);
        parameters.SetScalingTechnique(scaleTech);
        CryptoContext cc = GenCryptoContext(parameters);
        cc.Enable(PKE);
        cc.Enable(LEVELEDSHE);
        cc.Enable(ADVANCEDSHE);
        cc.Enable(MULTIPARTY);

        System.out.println("Running key generation (used for source data)...");
        System.out.println("Round 1 (party A) started.");
        KeyPair kp1 = cc.KeyGen();
        cc.KeySwitchGen(kp1.secretKey(), kp1.secretKey());
        System.out.println("Round 1 of key generation completed.");

        System.out.println("Round 2 (party B) started.");
        System.out.println("Joint public key for (s_a + s_b) is generated...");
        KeyPair kp2 = cc.MultipartyKeyGen(kp1.publicKey());

        double[] input = {-0.9, -0.8, -0.6, -0.4, -0.2, 0., 0.2, 0.4, 0.6, 0.8, 0.9};
        Plaintext plaintext1 = cc.MakeCKKSPackedPlaintext(input, 1, depth - 2);
        Ciphertext ciphertext1 = cc.Encrypt(kp2.publicKey(), plaintext1);

        Ciphertext ciphertextOutput = interactiveBootstrap(cc, ciphertext1, kp1, kp2);

        Plaintext plaintextMultiparty = jointDecrypt(cc, ciphertextOutput, kp1, kp2);
        plaintextMultiparty.SetLength(input.length);
        System.out.println("Original plaintext \n\t " + Arrays.toString(plaintext1.GetCKKSPackedValue()));
        System.out.println("Result after bootstrapping \n\t " + Arrays.toString(plaintextMultiparty.GetCKKSPackedValue()));
        assertClose(input, plaintextMultiparty.GetRealPackedValue(), 1e-3);
    }

    @Test
    public void chebyshev() {
        ScalingTechnique scaleTech = FLEXIBLEAUTO;
        System.out.println("Threshold FHE example with Scaling Technique " + scaleTech);
        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetMultiplicativeDepth(8);
        parameters.SetScalingModSize(50);
        parameters.SetBatchSize(16);
        parameters.SetScalingTechnique(scaleTech);
        CryptoContext cc = GenCryptoContext(parameters);
        cc.Enable(PKE);
        cc.Enable(LEVELEDSHE);
        cc.Enable(ADVANCEDSHE);
        cc.Enable(MULTIPARTY);

        System.out.println("Running key generation (used for source data)...");
        System.out.println("Round 1 (party A) started.");
        KeyPair kp1 = cc.KeyGen();
        EvalKey evalMultKey = cc.KeySwitchGen(kp1.secretKey(), kp1.secretKey());
        cc.EvalSumKeyGen(kp1.secretKey());
        EvalKeyMap evalSumKeys = cc.GetEvalSumKeyMap(kp1.secretKey().GetKeyTag());
        System.out.println("Round 1 of key generation completed.");

        System.out.println("Round 2 (party B) started.");
        System.out.println("Joint public key for (s_a + s_b) is generated...");
        KeyPair kp2 = cc.MultipartyKeyGen(kp1.publicKey());
        EvalKey evalMultKey2 = cc.MultiKeySwitchGen(kp2.secretKey(), kp2.secretKey(), evalMultKey);
        System.out.println("Joint evaluation multiplication key for (s_a + s_b) is generated...");
        EvalKey evalMultAB = cc.MultiAddEvalKeys(evalMultKey, evalMultKey2, kp2.publicKey().GetKeyTag());
        System.out.println("Joint evaluation multiplication key (s_a + s_b) is transformed into s_b*(s_a + s_b)...");
        EvalKey evalMultBAB = cc.MultiMultEvalKey(kp2.secretKey(), evalMultAB, kp2.publicKey().GetKeyTag());
        EvalKeyMap evalSumKeysB = cc.MultiEvalSumKeyGen(kp2.secretKey(), evalSumKeys, kp2.publicKey().GetKeyTag());
        System.out.println("Joint evaluation summation key for (s_a + s_b) is generated...");
        EvalKeyMap evalSumKeysJoin = cc.MultiAddEvalSumKeys(evalSumKeys, evalSumKeysB, kp2.publicKey().GetKeyTag());
        CryptoContext.InsertEvalSumKey(evalSumKeysJoin);
        System.out.println("Round 2 of key generation completed.");

        System.out.println("Round 3 (party A) started.");
        System.out.println("Joint key (s_a + s_b) is transformed into s_a*(s_a + s_b)...");
        EvalKey evalMultAAB = cc.MultiMultEvalKey(kp1.secretKey(), evalMultAB, kp2.publicKey().GetKeyTag());
        System.out.println("Computing the final evaluation multiplication key for (s_a + s_b)*(s_a + s_b)...");
        EvalKey evalMultFinal = cc.MultiAddEvalMultKeys(evalMultAAB, evalMultBAB, evalMultAB.GetKeyTag());
        CryptoContext.InsertEvalMultKey(List.of(evalMultFinal));
        System.out.println("Round 3 of key generation completed.");

        double[] input = {-4.0, -3.0, -2.0, -1.0, 0.0, 1.0, 2.0, 3.0, 4.0};
        double[] coefficients = {1.0, 0.558971, 0.0, -0.0943712, 0.0, 0.0215023, 0.0, -0.00505348, 0.0, 0.00119324,
                0.0, -0.000281928, 0.0, 0.0000664347, 0.0, -0.0000148709};
        double a = -4;
        double b = 4;

        Plaintext plaintext1 = cc.MakeCKKSPackedPlaintext(input);
        Ciphertext ciphertext1 = cc.Encrypt(kp2.publicKey(), plaintext1);
        ciphertext1 = cc.EvalChebyshevSeries(ciphertext1, coefficients, a, b);
        System.out.println("Ran Chebyshev interpolation");

        Ciphertext ciphertextOutput = interactiveBootstrap(cc, ciphertext1, kp1, kp2);

        Plaintext plaintextMultiparty = jointDecrypt(cc, ciphertextOutput, kp1, kp2);
        plaintextMultiparty.SetLength(input.length);
        System.out.println("\n Original Plaintext #1: \n " + plaintext1);
        System.out.println("\n Results of evaluating the polynomial with coefficients " + Arrays.toString(coefficients) + " \n");
        System.out.println("\n Ciphertext result: " + plaintextMultiparty);
        System.out.println("\n Plaintext result: ( 0.0179885, 0.0474289, 0.119205, 0.268936, 0.5, 0.731064, 0.880795, 0.952571, 0.982011 ) \n");
        System.out.println("\n Exact result: ( 0.0179862, 0.0474259, 0.119203, 0.268941, 0.5, 0.731059, 0.880797, 0.952574, 0.982014 ) \n");
        assertClose(new double[] {0.0179885, 0.0474289, 0.119205, 0.268936, 0.5, 0.731064, 0.880795, 0.952571, 0.982011},
                plaintextMultiparty.GetRealPackedValue(), 1e-3);

        System.out.println("\n Another round of Chebyshev interpolation after interactive bootstrapping: \n");
        ciphertextOutput = cc.EvalChebyshevSeries(ciphertextOutput, coefficients, a, b);
        System.out.println("Ran Chebyshev interpolation");
        plaintextMultiparty = jointDecrypt(cc, ciphertextOutput, kp1, kp2);
        plaintextMultiparty.SetLength(input.length);
        System.out.println("\n Ciphertext result: " + plaintextMultiparty);
        System.out.println("\n Plaintext result: ( 0.504497, 0.511855, 0.529766, 0.566832, 0.622459, 0.675039, 0.706987, 0.721632, 0.727508 )");
        assertClose(new double[] {0.504497, 0.511855, 0.529766, 0.566832, 0.622459, 0.675039, 0.706987, 0.721632, 0.727508},
                plaintextMultiparty.GetRealPackedValue(), 1e-3);
    }
}
