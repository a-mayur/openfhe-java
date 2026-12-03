package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static io.github.amayur.openfhe.examples.SimpleRealNumbersTest.assertClose;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.amayur.openfhe.*;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

// port of openfhe-python examples/pke/tckks-interactive-mp-bootstrapping.py
public class TckksInteractiveMpBootstrappingTest {
    static class Party {
        int id;
        List<Ciphertext> sharesPair;
        KeyPair kpShard;

        @Override
        public String toString() {
            return "Party " + id;
        }
    }

    @ParameterizedTest
    @EnumSource(value = ScalingTechnique.class, names = {"FIXEDMANUAL", "FIXEDAUTO", "FLEXIBLEAUTO", "FLEXIBLEAUTOEXT"})
    public void tckksCollectiveBoot(ScalingTechnique scaleTech) {
        assumeTrue(get_native_int() != 128 || scaleTech == FIXEDMANUAL || scaleTech == FIXEDAUTO,
                "FLEXIBLEAUTO and FLEXIBLEAUTOEXT are not supported for 128-bit CKKS");
        System.out.println("Interactive Multi-Party Bootstrapping Ciphertext (TCKKS) started ...\n");

        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        // A. Specify main parameters
        //  1. Secret key distribution: SPARSE_TERNARY gives the best performance but is not
        //     recommended for production; UNIFORM_TERNARY is more secure.
        SecretKeyDist secretKeyDist = UNIFORM_TERNARY;
        parameters.SetSecretKeyDist(secretKeyDist);
        //  2. Desired security level based on FHE standards.
        parameters.SetSecurityLevel(HEStd_128_classic);
        //  3. Scaling parameters.
        int dcrtBits = 50;
        int firstMod = 60;
        parameters.SetScalingModSize(dcrtBits);
        parameters.SetScalingTechnique(scaleTech);
        parameters.SetFirstModSize(firstMod);
        //  4. Multiplicative depth: the bootstrapping consumes no levels of the ciphertext
        //     but needs a few to be available.
        int multiplicativeDepth = 7;
        parameters.SetMultiplicativeDepth(multiplicativeDepth);
        parameters.SetKeySwitchTechnique(HYBRID);
        int batchSize = 4;
        parameters.SetBatchSize(batchSize);
        //  5. Protocol-specific parameter: SLACK (default) or COMPACT. SLACK has weaker security
        //     assumptions and is slightly less efficient.
        CompressionLevel compressionLevel = CompressionLevel.SLACK;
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
        System.out.println("TCKKS scheme number of slots         " + maxNumSlots);
        System.out.println("TCKKS scheme max number of slots     " + maxNumSlots);
        System.out.println("TCKKS example with Scaling Technique " + scaleTech);

        int numParties = 3;
        System.out.println("\n===========================IntMPBoot protocol parameters===========================\n");
        System.out.println("number of parties: " + numParties + "\n");
        System.out.println("===============================================================\n");

        Party[] parties = new Party[numParties];
        // Round 1 (party A)
        System.out.println("Running key generation (used for source data)...\n");
        for (int i = 0; i < numParties; i++) {
            parties[i] = new Party();
            parties[i].id = i;
            System.out.println(parties[i] + " started.");
            if (i == 0) parties[i].kpShard = cryptoContext.KeyGen();
            else parties[i].kpShard = cryptoContext.MultipartyKeyGen(parties[0].kpShard.publicKey());
            System.out.println("Party " + i + " key generation completed.\n");
        }
        System.out.println("Joint public key for (s_0 + s_1 + ... + s_n) is generated...");

        // Assert everything is good
        for (int i = 0; i < numParties; i++) assertTrue(parties[i].kpShard.good(), "Key generation failed for party " + i + "!\n");

        // Generate collective public key
        List<PrivateKey> secretKeys = new ArrayList<>();
        for (int i = 0; i < numParties; i++) secretKeys.add(parties[i].kpShard.secretKey());
        KeyPair kpMultiparty = cryptoContext.MultipartyKeyGen(secretKeys);

        // Prepare input vector
        double[] msg1 = {-0.9, -0.8, 0.2, 0.4};
        Plaintext ptxt1 = cryptoContext.MakeCKKSPackedPlaintext(msg1);

        // Encryption
        Ciphertext inCtxt = cryptoContext.Encrypt(kpMultiparty.publicKey(), ptxt1);
        System.out.println("Compressing ctxt to the smallest possible number of towers!\n");
        inCtxt = cryptoContext.IntMPBootAdjustScale(inCtxt);

        System.out.println("\n============================ INTERACTIVE BOOTSTRAPPING STARTS ============================\n");
        // Leading party (P0) generates a Common Random Poly (a) at max coefficient modulus (QNumPrime).
        // a is sampled at random uniformly from R_{Q}
        Ciphertext a = cryptoContext.IntMPBootRandomElementGen(parties[0].kpShard.publicKey());
        System.out.println("Common Random Poly (a) has been generated with coefficient modulus Q\n");

        // Each party generates its own shares: maskedDecryptionShare and reEncryptionShare
        List<List<Ciphertext>> sharePairVec = new ArrayList<>();
        // Make a copy of input ciphertext and remove the first element (c0), we only
        // c1 for IntMPBootDecrypt
        Ciphertext c1 = inCtxt.Clone();
        c1.RemoveElement(0);
        for (int i = 0; i < numParties; i++) {
            System.out.println("Party " + i + " started its part in Collective Bootstrapping Protocol.\n");
            parties[i].sharesPair = cryptoContext.IntMPBootDecrypt(parties[i].kpShard.secretKey(), c1, a);
            sharePairVec.add(parties[i].sharesPair);
        }

        // P0 finalizes the protocol by aggregating the shares and reEncrypting the results
        List<Ciphertext> aggregatedSharesPair = cryptoContext.IntMPBootAdd(sharePairVec);
        Ciphertext outCtxt = cryptoContext.IntMPBootEncrypt(parties[0].kpShard.publicKey(), aggregatedSharesPair, a, inCtxt);
        System.out.println("\n============================ INTERACTIVE BOOTSTRAPPING ENDED ============================\n");

        // INTERACTIVE DECRYPTION: Party 0 does lead decryption, the others do main decryption
        System.out.println("\n============================ INTERACTIVE DECRYPTION STARTED ============================ \n");
        List<Ciphertext> partialCiphertextVec = new ArrayList<>();
        System.out.println("Party 0 started its part in the collective decryption protocol\n");
        partialCiphertextVec.add(cryptoContext.MultipartyDecryptLead(List.of(outCtxt), parties[0].kpShard.secretKey()).get(0));
        for (int i = 1; i < numParties; i++) {
            System.out.println("Party " + i + " started its part in the collective decryption protocol\n");
            partialCiphertextVec.add(cryptoContext.MultipartyDecryptMain(List.of(outCtxt), parties[i].kpShard.secretKey()).get(0));
        }

        // Checking the results
        System.out.println("MultipartyDecryptFusion ...\n");
        Plaintext plaintextMultiparty = cryptoContext.MultipartyDecryptFusion(partialCiphertextVec);
        plaintextMultiparty.SetLength(msg1.length);
        System.out.println("Original plaintext \n\t " + Arrays.toString(ptxt1.GetCKKSPackedValue()) + "\n");
        System.out.println("Result after bootstrapping \n\t " + Arrays.toString(plaintextMultiparty.GetCKKSPackedValue()) + "\n");
        System.out.println("\n============================ INTERACTIVE DECRYPTION ENDED ============================\n");
        assertClose(msg1, plaintextMultiparty.GetRealPackedValue(), 1e-3);
    }
}
