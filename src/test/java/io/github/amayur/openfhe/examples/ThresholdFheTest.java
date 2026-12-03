package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static io.github.amayur.openfhe.examples.SimpleRealNumbersTest.assertClose;
import static org.junit.jupiter.api.Assertions.*;

import io.github.amayur.openfhe.*;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

// port of openfhe-python examples/pke/threshold-fhe.py
public class ThresholdFheTest {
    static void printParameters(CryptoContext cc) {
        System.out.println("p = " + cc.GetPlaintextModulus());
        System.out.println("n = " + cc.GetCyclotomicOrder() / 2.0);
        System.out.println("lo2 q = " + Math.log(cc.GetModulus()) / Math.log(2));
    }

    static Plaintext fuse(CryptoContext cc, Ciphertext ct, KeyPair lead, KeyPair... main) {
        List<Ciphertext> partials = new java.util.ArrayList<>();
        partials.add(cc.MultipartyDecryptLead(List.of(ct), lead.secretKey()).get(0));
        for (KeyPair kp : main) partials.add(cc.MultipartyDecryptMain(List.of(ct), kp.secretKey()).get(0));
        return cc.MultipartyDecryptFusion(partials);
    }

    // two-party key generation of the joint public key, eval mult key and eval sum keys
    static KeyPair[] twoPartyKeyGen(CryptoContext cc) {
        System.out.println("Running key generation (used for source data)...");
        // Round 1 (party A)
        System.out.println("Round 1 (party A) started.");
        KeyPair kp1 = cc.KeyGen();
        // Generate evalmult key part for A
        EvalKey evalMultKey = cc.KeySwitchGen(kp1.secretKey(), kp1.secretKey());
        // Generate evalsum key part for A
        cc.EvalSumKeyGen(kp1.secretKey());
        EvalKeyMap evalSumKeys = cc.GetEvalSumKeyMap(kp1.secretKey().GetKeyTag());
        System.out.println("Round 1 of key generation completed.");

        // Round 2 (party B)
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
        return new KeyPair[] {kp1, kp2};
    }

    @Test
    public void runBGVrnsAdditive() {
        System.out.println("\n=================RUNNING FOR BGVrns - Additive =====================");
        CCParamsBGVRNS parameters = new CCParamsBGVRNS();
        parameters.SetPlaintextModulus(65537);
        // NOISE_FLOODING_MULTIPARTY adds extra noise to the ciphertext before decrypting
        // and is most secure mode of threshold FHE for BFV and BGV.
        parameters.SetMultipartyMode(NOISE_FLOODING_MULTIPARTY);
        parameters.SetMultiplicativeDepth(0);
        parameters.SetKeySwitchTechnique(BV);
        parameters.SetDigitSize(10);

        CryptoContext cc = GenCryptoContext(parameters);
        cc.Enable(PKE);
        cc.Enable(KEYSWITCH);
        cc.Enable(LEVELEDSHE);
        cc.Enable(ADVANCEDSHE);
        cc.Enable(MULTIPARTY);
        printParameters(cc);

        System.out.println("Running key generation (used for source data)...");
        // Round 1 (party A)
        KeyPair kp1 = cc.KeyGen();
        // Round 2 (party B)
        KeyPair kp2 = cc.MultipartyKeyGen(kp1.publicKey());
        // Round 3 (party C)
        KeyPair kp3 = cc.MultipartyKeyGen(kp2.publicKey());
        assertTrue(kp1.good(), "Key generation failed!");
        assertTrue(kp2.good(), "Key generation failed!");
        assertTrue(kp3.good(), "Key generation failed!");

        long[] vectorOfInts1 = {1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0};
        long[] vectorOfInts2 = {1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0};
        long[] vectorOfInts3 = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0};
        Plaintext plaintext1 = cc.MakePackedPlaintext(vectorOfInts1);
        Plaintext plaintext2 = cc.MakePackedPlaintext(vectorOfInts2);
        Plaintext plaintext3 = cc.MakePackedPlaintext(vectorOfInts3);

        // Encryption with the joint public key
        Ciphertext ciphertext1 = cc.Encrypt(kp3.publicKey(), plaintext1);
        Ciphertext ciphertext2 = cc.Encrypt(kp3.publicKey(), plaintext2);
        Ciphertext ciphertext3 = cc.Encrypt(kp3.publicKey(), plaintext3);

        // EvalAdd Operation on Re-Encrypted Data
        Ciphertext ciphertextAdd12 = cc.EvalAdd(ciphertext1, ciphertext2);
        Ciphertext ciphertextAdd123 = cc.EvalAdd(ciphertextAdd12, ciphertext3);

        // Decryption after Accumulation Operation on Encrypted Data with Multiparty:
        // the lead party decrypts first, the other parties follow
        Plaintext plaintextMultipartyNew = fuse(cc, ciphertextAdd123, kp1, kp2, kp3);

        System.out.println("\n Original Plaintext: \n");
        System.out.println(plaintext1);
        System.out.println(plaintext2);
        System.out.println(plaintext3);
        plaintextMultipartyNew.SetLength(plaintext1.GetLength());
        System.out.println("\n Resulting Fused Plaintext adding 3 ciphertexts: \n");
        System.out.println(plaintextMultipartyNew);
        System.out.println("\n");
        assertArrayEquals(new long[] {3, 3, 4, 6, 7, 7, 8, 8, 9, 10, 0, 0}, plaintextMultipartyNew.GetPackedValue());
    }

    @Test
    public void runBFVrns() {
        System.out.println("\n=================RUNNING FOR BFVrns=====================");
        int batchSize = 16;
        CCParamsBFVRNS parameters = new CCParamsBFVRNS();
        parameters.SetPlaintextModulus(65537);
        parameters.SetBatchSize(batchSize);
        parameters.SetMultiplicativeDepth(2);
        // NOISE_FLOODING_MULTIPARTY adds extra noise to the ciphertext before decrypting
        // and is most secure mode of threshold FHE for BFV and BGV.
        parameters.SetMultipartyMode(NOISE_FLOODING_MULTIPARTY);

        CryptoContext cc = GenCryptoContext(parameters);
        cc.Enable(PKE);
        cc.Enable(KEYSWITCH);
        cc.Enable(LEVELEDSHE);
        cc.Enable(ADVANCEDSHE);
        cc.Enable(MULTIPARTY);
        printParameters(cc);

        KeyPair[] kps = twoPartyKeyGen(cc);
        KeyPair kp1 = kps[0], kp2 = kps[1];

        long[] vectorOfInts1 = {1, 2, 3, 4, 5, 6, 5, 4, 3, 2, 1, 0};
        long[] vectorOfInts2 = {1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0};
        long[] vectorOfInts3 = {2, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0};
        Plaintext plaintext1 = cc.MakePackedPlaintext(vectorOfInts1);
        Plaintext plaintext2 = cc.MakePackedPlaintext(vectorOfInts2);
        Plaintext plaintext3 = cc.MakePackedPlaintext(vectorOfInts3);

        Ciphertext ciphertext1 = cc.Encrypt(kp2.publicKey(), plaintext1);
        Ciphertext ciphertext2 = cc.Encrypt(kp2.publicKey(), plaintext2);
        Ciphertext ciphertext3 = cc.Encrypt(kp2.publicKey(), plaintext3);

        Ciphertext ciphertextAdd123 = cc.EvalAdd(cc.EvalAdd(ciphertext1, ciphertext2), ciphertext3);
        Ciphertext ciphertextMult = cc.EvalMult(ciphertext1, ciphertext3);
        Ciphertext ciphertextEvalSum = cc.EvalSum(ciphertext3, batchSize);

        Plaintext plaintextMultipartyNew = fuse(cc, ciphertextAdd123, kp1, kp2);
        System.out.println("\n Original Plaintext: \n");
        System.out.println(plaintext1);
        System.out.println(plaintext2);
        System.out.println(plaintext3);
        plaintextMultipartyNew.SetLength(plaintext1.GetLength());
        System.out.println("\n Resulting Fused Plaintext: \n");
        System.out.println(plaintextMultipartyNew);
        System.out.println("\n");
        assertArrayEquals(new long[] {4, 4, 6, 9, 11, 12, 12, 12, 12, 12, 1, 0}, plaintextMultipartyNew.GetPackedValue());

        Plaintext plaintextMultipartyMult = fuse(cc, ciphertextMult, kp1, kp2);
        plaintextMultipartyMult.SetLength(plaintext1.GetLength());
        System.out.println("\n Resulting Fused Plaintext after Multiplication of plaintexts 1 and 3: \n");
        System.out.println(plaintextMultipartyMult);
        System.out.println("\n");
        assertArrayEquals(new long[] {2, 4, 9, 16, 25, 36, 35, 32, 27, 20, 0, 0}, plaintextMultipartyMult.GetPackedValue());

        Plaintext plaintextMultipartyEvalSum = fuse(cc, ciphertextEvalSum, kp1, kp2);
        plaintextMultipartyEvalSum.SetLength(plaintext1.GetLength());
        System.out.println("\n Fused result after summation of ciphertext 3: \n");
        System.out.println(plaintextMultipartyEvalSum);
        // slot i holds the sum of slots i .. i+batchSize-1
        assertArrayEquals(new long[] {56, 54, 52, 49, 45, 40, 34, 27, 19, 10, 0, 0}, plaintextMultipartyEvalSum.GetPackedValue());
    }

    @Test
    public void runCKKS() {
        System.out.println("\n=================RUNNING FOR CKKS=====================");
        int batchSize = 16;
        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetMultiplicativeDepth(3);
        parameters.SetScalingModSize(50);
        parameters.SetBatchSize(batchSize);

        CryptoContext cc = GenCryptoContext(parameters);
        cc.Enable(PKE);
        cc.Enable(KEYSWITCH);
        cc.Enable(LEVELEDSHE);
        cc.Enable(ADVANCEDSHE);
        cc.Enable(MULTIPARTY);
        printParameters(cc);

        KeyPair[] kps = twoPartyKeyGen(cc);
        KeyPair kp1 = kps[0], kp2 = kps[1];

        double[] vectorOfInts1 = {1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 5.0, 4.0, 3.0, 2.0, 1.0, 0.0};
        double[] vectorOfInts2 = {1.0, 0.0, 0.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0};
        double[] vectorOfInts3 = {2.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 0.0, 0.0};
        Plaintext plaintext1 = cc.MakeCKKSPackedPlaintext(vectorOfInts1);
        Plaintext plaintext2 = cc.MakeCKKSPackedPlaintext(vectorOfInts2);
        Plaintext plaintext3 = cc.MakeCKKSPackedPlaintext(vectorOfInts3);

        Ciphertext ciphertext1 = cc.Encrypt(kp2.publicKey(), plaintext1);
        Ciphertext ciphertext2 = cc.Encrypt(kp2.publicKey(), plaintext2);
        Ciphertext ciphertext3 = cc.Encrypt(kp2.publicKey(), plaintext3);

        Ciphertext ciphertextAdd12 = cc.EvalAdd(ciphertext1, ciphertext2);
        Ciphertext ciphertextAdd123 = cc.EvalAdd(ciphertextAdd12, ciphertext3);
        Ciphertext ciphertextMultTemp = cc.EvalMult(ciphertext1, ciphertext3);
        Ciphertext ciphertextMult = cc.ModReduce(ciphertextMultTemp);
        Ciphertext ciphertextEvalSum = cc.EvalSum(ciphertext3, batchSize);

        Plaintext plaintextMultipartyNew = fuse(cc, ciphertextAdd123, kp1, kp2);
        System.out.println("\n Original Plaintext: \n");
        System.out.println(plaintext1);
        System.out.println(plaintext2);
        System.out.println(plaintext3);
        plaintextMultipartyNew.SetLength(plaintext1.GetLength());
        System.out.println("\n Resulting Fused Plaintext: \n");
        System.out.println(plaintextMultipartyNew);
        System.out.println("\n");
        assertClose(new double[] {4, 4, 6, 9, 11, 12, 12, 12, 12, 12, 1, 0}, plaintextMultipartyNew.GetRealPackedValue(), 1e-3);

        Plaintext plaintextMultipartyMult = fuse(cc, ciphertextMult, kp1, kp2);
        plaintextMultipartyMult.SetLength(plaintext1.GetLength());
        System.out.println("\n Resulting Fused Plaintext after Multiplication of plaintexts 1 and 3: \n");
        System.out.println(plaintextMultipartyMult);
        System.out.println("\n");
        assertClose(new double[] {2, 4, 9, 16, 25, 36, 35, 32, 27, 20, 0, 0}, plaintextMultipartyMult.GetRealPackedValue(), 1e-3);

        Plaintext plaintextMultipartyEvalSum = fuse(cc, ciphertextEvalSum, kp1, kp2);
        plaintextMultipartyEvalSum.SetLength(plaintext1.GetLength());
        System.out.println("\n Fused result after the Summation of ciphertext 3: \n");
        System.out.println(plaintextMultipartyEvalSum);
        System.out.println("EvalSum slots: " + Arrays.toString(plaintextMultipartyEvalSum.GetRealPackedValue()));
        // CKKS rotations are cyclic over the batchSize slots, so every slot holds the full sum
        double[] sum = new double[12];
        Arrays.fill(sum, 56);
        assertClose(sum, plaintextMultipartyEvalSum.GetRealPackedValue(), 1e-3);
    }
}
