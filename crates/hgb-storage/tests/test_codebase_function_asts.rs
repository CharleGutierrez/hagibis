//! Zero-mock integration tests for LanceDB table `codebase_function_asts`

use tempfile::tempdir;

use hgb_storage::codebase_function_ast_index::{
    CodebaseFunctionAstStore, FunctionAstMetadata, FUNCTION_AST_VECTOR_DIM,
};

fn generate_deterministic_vector(seed: usize) -> Vec<f32> {
    let mut vec = vec![0.0f32; FUNCTION_AST_VECTOR_DIM];
    for (i, v) in vec.iter_mut().enumerate() {
        let angle = (i * seed + 7) as f32;
        *v = angle.sin();
    }
    let norm = vec.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 0.0 {
        for v in &mut vec {
            *v /= norm;
        }
    }
    vec
}

#[test]
fn test_codebase_function_asts_table_lifecycle() {
    let temp = tempdir().expect("tempdir");
    let store = CodebaseFunctionAstStore::open_or_create(temp.path()).expect("store open");

    assert_eq!(store.count(), 0);

    // Create 5 sample function AST metadata records
    let mut records = Vec::new();
    for i in 1..=5 {
        let mut meta = FunctionAstMetadata::new(
            format!("crate_{}", i),
            format!("src/module_{}.rs", i),
            format!("func_{}", i),
            format!("pub fn func_{}(val: usize) -> usize", i),
            format!("pub fn func_{}(val: usize) -> usize {{ val * 2 }}", i),
        );
        meta.cyclomatic_complexity = i as u32;
        meta.ast_depth = (i + 1) as u32;
        meta.token_entropy = 2.5 + (i as f64 * 0.2);
        if i % 2 == 0 {
            meta.optimization_tags.push("pre_optimized".to_string());
            meta.optimization_tags.push("simd_vectorized".to_string());
            meta.has_simd = true;
        } else {
            meta.optimization_tags.push("general_routine".to_string());
        }

        let vec = generate_deterministic_vector(i);
        records.push((meta, vec));
    }

    let indexed = store.index_functions_batch(&records).expect("batch index");
    assert_eq!(indexed, 5);
    assert_eq!(store.count(), 5);

    // Similarity search with query vector for func_2 (pre_optimized)
    let q_vec = generate_deterministic_vector(2);
    let matches = store
        .search_similar_optimized_functions(&q_vec, Some("pre_optimized"), 3)
        .expect("search");

    assert!(!matches.is_empty());
    assert_eq!(matches[0].0.function_name, "func_2");
    assert!(matches[0].1 > 0.99); // Cosine score near 1.0 for identical vector

    // Ensure non-optimized functions are excluded when filter applied
    for (m, _) in &matches {
        assert!(m.optimization_tags.contains(&"pre_optimized".to_string()));
    }
}
