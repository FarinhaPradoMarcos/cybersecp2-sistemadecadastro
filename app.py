from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import re

app = Flask(__name__)
app.secret_key = 'chave_secreta_super_segura_para_sessoes'

def get_db_connection():
    conn = sqlite3.connect('database.db')
    conn.row_factory = sqlite3.Row
    return conn

def is_password_strong(password):
    if len(password) < 8:
        return False
    if not re.search("[a-z]", password):
        return False
    if not re.search("[A-Z]", password):
        return False
    if not re.search("[0-9]", password):
        return False
    return True

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        confirm_password = request.form['confirm_password']

        if not username or not password or not confirm_password:
            flash('Todos os campos são obrigatórios!', 'error_comum')
            return render_template('register.html')

        if password != confirm_password:
            flash('As senhas digitadas não coincidem!', 'error_comum')
            return render_template('register.html')

        if not is_password_strong(password):
            flash('A senha deve ter pelo menos 8 caracteres, incluindo letras maiúsculas, minúsculas e números.', 'error_comum')
            return render_template('register.html')

        password_hash = generate_password_hash(password)

        conn = get_db_connection()
        try:
            conn.execute('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)', (username, password_hash, 'user'))
            conn.commit()
            flash('Cadastro realizado com sucesso! Faça o login.', 'success')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('O nome de usuário já existe. Por favor, escolha outro.', 'error_comum')
        finally:
            conn.close()

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']

        if not username or not password:
            flash('Por favor, preencha o nome de usuário e a senha.', 'error_comum')
            return render_template('login.html')

        conn = get_db_connection()
        user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        conn.close()

        if user is None:
            flash('Usuário não encontrado.', 'error_comum')
        elif not check_password_hash(user['password_hash'], password):
            flash('Senha incorreta.', 'error_comum')
        else:
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']
            return redirect(url_for('dashboard'))

    return render_template('login.html')

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        flash('Por favor, faça login para acessar a área restrita.', 'error_seguranca')
        return redirect(url_for('login'))
    
    users_list = []
    if session.get('role') == 'admin':
        conn = get_db_connection()
        users_list = conn.execute('SELECT id, username, role FROM users').fetchall()
        conn.close()
        
    return render_template('dashboard.html', username=session['username'], role=session['role'], users=users_list)

@app.route('/admin/add_user', methods=['POST'])
def admin_add_user():
    if 'user_id' not in session or session.get('role') != 'admin':
        flash('Acesso negado. Apenas administradores podem realizar esta ação.', 'error_seguranca')
        return redirect(url_for('dashboard'))
        
    username = request.form['username'].strip()
    password = request.form['password']
    role = request.form['role']

    if not username or not password or not role:
        flash('Todos os campos são obrigatórios para criar um usuário.', 'error_comum')
        return redirect(url_for('dashboard'))

    if not is_password_strong(password):
        flash('A senha do novo usuário deve seguir as regras de segurança (8+ caracteres, Maiúsculas, Minúsculas e Números).', 'error_comum')
        return redirect(url_for('dashboard'))

    password_hash = generate_password_hash(password)
    
    conn = get_db_connection()
    try:
        conn.execute('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)', (username, password_hash, role))
        conn.commit()
        flash(f'Usuário "{username}" cadastrado com sucesso!', 'success')
    except sqlite3.IntegrityError:
        flash('Erro: Este nome de usuário já está em uso.', 'error_comum')
    finally:
        conn.close()

    return redirect(url_for('dashboard'))

@app.route('/admin/delete_user/<int:user_id>', methods=['POST'])
def admin_delete_user(user_id):
    if 'user_id' not in session or session.get('role') != 'admin':
        flash('Acesso negado. Apenas administradores podem remover usuários.', 'error_seguranca')
        return redirect(url_for('dashboard'))

    conn = get_db_connection()
    target_user = conn.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
    
    if not target_user:
        conn.close()
        flash('Usuário não encontrado.', 'error_comum')
        return redirect(url_for('dashboard'))
    
    if target_user['role'] == 'admin':
        admin_count = conn.execute('SELECT COUNT(*) FROM users WHERE role = "admin"').fetchone()[0]
        if admin_count <= 1:
            conn.close()
            flash('Ação Bloqueada por Segurança: O sistema não pode ficar sem nenhum administrador ativo!', 'error_seguranca')
            return redirect(url_for('dashboard'))

    conn.execute('DELETE FROM users WHERE id = ?', (user_id,))
    conn.commit()
    conn.close()

    flash('Usuário removido com sucesso do sistema.', 'success')
    return redirect(url_for('dashboard'))

@app.route('/logout')
def logout():
    session.clear()
    flash('Você saiu do sistema.', 'success')
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=True)