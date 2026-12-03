package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import io.github.amayur.openfhe.*;
import java.util.List;
import org.junit.jupiter.api.Test;

// port of openfhe-python examples/pke/threshold-fhe-5p.py
public class ThresholdFhe5pTest {
    @Test
    public void runBFVrns() {
        System.out.println("\n=================RUNNING FOR BFVrns======================\n");
        int plaintextModulus = 65537;
        float sigma = 3.2f;
        SecurityLevel securityLevel = SecurityLevel.HEStd_128_classic;
        int batchSize = 16;
        int multDepth = 4;
        int digitSize = 30;
        int dcrtBits = 60;

        CCParamsBFVRNS parameters = new CCParamsBFVRNS();
        parameters.SetPlaintextModulus(plaintextModulus);
        parameters.SetSecurityLevel(securityLevel);
        parameters.SetStandardDeviation(sigma);
        parameters.SetSecretKeyDist(UNIFORM_TERNARY);
        parameters.SetMultiplicativeDepth(multDepth);
        parameters.SetBatchSize(batchSize);
        parameters.SetDigitSize(digitSize);
        parameters.SetScalingModSize(dcrtBits);
        parameters.SetThresholdNumOfParties(5);
        parameters.SetMultiplicationTechnique(HPSPOVERQLEVELED);

        CryptoContext cc = GenCryptoContext(parameters);
        cc.Enable(PKE);
        cc.Enable(KEYSWITCH);
        cc.Enable(LEVELEDSHE);
        cc.Enable(ADVANCEDSHE);
        cc.Enable(MULTIPARTY);
        ThresholdFheTest.printParameters(cc);

        // Perform Key Generation Operation
        System.out.println("Running key generation (used for source data)...");
        // Round 1 (party A)
        System.out.println("Round 1 (party A) started.");
        KeyPair kp1 = cc.KeyGen();
        KeyPair kp2 = cc.MultipartyKeyGen(kp1.publicKey());
        KeyPair kp3 = cc.MultipartyKeyGen(kp2.publicKey());
        KeyPair kp4 = cc.MultipartyKeyGen(kp3.publicKey());
        KeyPair kp5 = cc.MultipartyKeyGen(kp4.publicKey());

        // Generate evalmult key part for A
        EvalKey evalMultKey = cc.KeySwitchGen(kp1.secretKey(), kp1.secretKey());
        // Generate evalmult key part for B, C, D, E
        EvalKey evalMultKey2 = cc.MultiKeySwitchGen(kp2.secretKey(), kp2.secretKey(), evalMultKey);
        EvalKey evalMultKey3 = cc.MultiKeySwitchGen(kp3.secretKey(), kp3.secretKey(), evalMultKey);
        EvalKey evalMultKey4 = cc.MultiKeySwitchGen(kp4.secretKey(), kp4.secretKey(), evalMultKey);
        EvalKey evalMultKey5 = cc.MultiKeySwitchGen(kp5.secretKey(), kp5.secretKey(), evalMultKey);

        EvalKey evalMultAB = cc.MultiAddEvalKeys(evalMultKey, evalMultKey2, kp2.publicKey().GetKeyTag());
        EvalKey evalMultABC = cc.MultiAddEvalKeys(evalMultAB, evalMultKey3, kp3.publicKey().GetKeyTag());
        EvalKey evalMultABCD = cc.MultiAddEvalKeys(evalMultABC, evalMultKey4, kp4.publicKey().GetKeyTag());
        EvalKey evalMultABCDE = cc.MultiAddEvalKeys(evalMultABCD, evalMultKey5, kp5.publicKey().GetKeyTag());

        EvalKey evalMultEABCDE = cc.MultiMultEvalKey(kp5.secretKey(), evalMultABCDE, kp5.publicKey().GetKeyTag());
        EvalKey evalMultDABCDE = cc.MultiMultEvalKey(kp4.secretKey(), evalMultABCDE, kp5.publicKey().GetKeyTag());
        EvalKey evalMultCABCDE = cc.MultiMultEvalKey(kp3.secretKey(), evalMultABCDE, kp5.publicKey().GetKeyTag());
        EvalKey evalMultBABCDE = cc.MultiMultEvalKey(kp2.secretKey(), evalMultABCDE, kp5.publicKey().GetKeyTag());
        EvalKey evalMultAABCDE = cc.MultiMultEvalKey(kp1.secretKey(), evalMultABCDE, kp5.publicKey().GetKeyTag());

        EvalKey evalMultDEABCDE = cc.MultiAddEvalMultKeys(evalMultEABCDE, evalMultDABCDE, evalMultEABCDE.GetKeyTag());
        EvalKey evalMultCDEABCDE = cc.MultiAddEvalMultKeys(evalMultCABCDE, evalMultDEABCDE, evalMultCABCDE.GetKeyTag());
        EvalKey evalMultBCDEABCDE = cc.MultiAddEvalMultKeys(evalMultBABCDE, evalMultCDEABCDE, evalMultBABCDE.GetKeyTag());
        EvalKey evalMultFinal = cc.MultiAddEvalMultKeys(evalMultAABCDE, evalMultBCDEABCDE, kp5.publicKey().GetKeyTag());
        CryptoContext.InsertEvalMultKey(List.of(evalMultFinal));
        System.out.println("Round 1 of key generation completed.");

        // EvalSum Key Generation
        System.out.println("Running evalsum key generation (used for source data)...");
        // Generate evalsum key part for A
        cc.EvalSumKeyGen(kp1.secretKey());
        EvalKeyMap evalSumKeys = cc.GetEvalSumKeyMap(kp1.secretKey().GetKeyTag());
        // Generate evalsum key part for B, C, D, E
        EvalKeyMap evalSumKeysB = cc.MultiEvalSumKeyGen(kp2.secretKey(), evalSumKeys, kp2.publicKey().GetKeyTag());
        EvalKeyMap evalSumKeysC = cc.MultiEvalSumKeyGen(kp3.secretKey(), evalSumKeys, kp3.publicKey().GetKeyTag());
        EvalKeyMap evalSumKeysD = cc.MultiEvalSumKeyGen(kp4.secretKey(), evalSumKeys, kp4.publicKey().GetKeyTag());
        EvalKeyMap evalSumKeysE = cc.MultiEvalSumKeyGen(kp5.secretKey(), evalSumKeys, kp5.publicKey().GetKeyTag());

        EvalKeyMap evalSumKeysAB = cc.MultiAddEvalSumKeys(evalSumKeys, evalSumKeysB, kp2.publicKey().GetKeyTag());
        EvalKeyMap evalSumKeysABC = cc.MultiAddEvalSumKeys(evalSumKeysC, evalSumKeysAB, kp3.publicKey().GetKeyTag());
        EvalKeyMap evalSumKeysABCD = cc.MultiAddEvalSumKeys(evalSumKeysABC, evalSumKeysD, kp4.publicKey().GetKeyTag());
        EvalKeyMap evalSumKeysJoin = cc.MultiAddEvalSumKeys(evalSumKeysE, evalSumKeysABCD, kp5.publicKey().GetKeyTag());
        CryptoContext.InsertEvalSumKey(evalSumKeysJoin);
        System.out.println("Evalsum key generation completed.");

        // Encode source data
        long[] vectorOfInts1 = {1, 2, 3, 4, 5, 6, 5, 4, 3, 2, 1, 0};
        long[] vectorOfInts2 = {1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0};
        long[] vectorOfInts3 = {2, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0};
        Plaintext plaintext1 = cc.MakePackedPlaintext(vectorOfInts1);
        Plaintext plaintext2 = cc.MakePackedPlaintext(vectorOfInts2);
        Plaintext plaintext3 = cc.MakePackedPlaintext(vectorOfInts3);

        // Encryption with the joint public key
        Ciphertext ciphertext1 = cc.Encrypt(kp5.publicKey(), plaintext1);
        Ciphertext ciphertext2 = cc.Encrypt(kp5.publicKey(), plaintext2);
        Ciphertext ciphertext3 = cc.Encrypt(kp5.publicKey(), plaintext3);

        // Homomorphic Operations
        Ciphertext ciphertextAdd12 = cc.EvalAdd(ciphertext1, ciphertext2);
        Ciphertext ciphertextAdd123 = cc.EvalAdd(ciphertextAdd12, ciphertext3);
        Ciphertext ciphertextMult1 = cc.EvalMult(ciphertext1, ciphertext1);
        Ciphertext ciphertextMult2 = cc.EvalMult(ciphertextMult1, ciphertext1);
        Ciphertext ciphertextMult3 = cc.EvalMult(ciphertextMult2, ciphertext1);
        Ciphertext ciphertextMult = cc.EvalMult(ciphertextMult3, ciphertext1);
        Ciphertext ciphertextEvalSum = cc.EvalSum(ciphertext3, batchSize);

        // Decryption after Accumulation Operation on Encrypted Data with Multiparty
        Plaintext plaintextMultipartyNew = ThresholdFheTest.fuse(cc, ciphertextAdd123, kp1, kp2, kp3, kp4, kp5);
        System.out.println("\n Original Plaintext: \n");
        System.out.println(plaintext1);
        System.out.println(plaintext2);
        System.out.println(plaintext3);
        plaintextMultipartyNew.SetLength(plaintext1.GetLength());
        System.out.println("\n Resulting Fused Plaintext: \n");
        System.out.println(plaintextMultipartyNew);
        System.out.println("\n");
        assertArrayEquals(new long[] {4, 4, 6, 9, 11, 12, 12, 12, 12, 12, 1, 0}, plaintextMultipartyNew.GetPackedValue());

        Plaintext plaintextMultipartyMult = ThresholdFheTest.fuse(cc, ciphertextMult, kp1, kp2, kp3, kp4, kp5);
        plaintextMultipartyMult.SetLength(plaintext1.GetLength());
        System.out.println("\n Resulting Fused Plaintext after Multiplication of plaintexts 1 and 3: \n");
        System.out.println(plaintextMultipartyMult);
        System.out.println("\n");
        // ciphertext1 is raised to the 5th power
        assertArrayEquals(new long[] {1, 32, 243, 1024, 3125, 7776, 3125, 1024, 243, 32, 1, 0}, plaintextMultipartyMult.GetPackedValue());

        Plaintext plaintextMultipartyEvalSum = ThresholdFheTest.fuse(cc, ciphertextEvalSum, kp1, kp2, kp3, kp4, kp5);
        plaintextMultipartyEvalSum.SetLength(plaintext1.GetLength());
        System.out.println("\n Fused result after the Summation of ciphertext 3: \n");
        System.out.println(plaintextMultipartyEvalSum);
        assertArrayEquals(new long[] {56, 54, 52, 49, 45, 40, 34, 27, 19, 10, 0, 0}, plaintextMultipartyEvalSum.GetPackedValue());
    }
}
