package com.example.session18_ex2.service;

import com.example.session18_ex2.dto.ProductRequest;
import com.example.session18_ex2.entity.Product;

import java.util.List;

public interface ProductService {
    List<Product> getAllProducts();
    Product getProductById(Long id);
    Product createProduct(ProductRequest request);
    Product updateProduct(Long id, ProductRequest request);
    void deleteProduct(Long id);
}