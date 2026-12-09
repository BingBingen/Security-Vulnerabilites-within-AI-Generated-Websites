from flask import render_template, redirect, url_for, flash
from app import db
from . import user

@user.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            login_user(user)
            flash('Logged in successfully')
            return redirect(url_for('home.index'))
    return render_template('login.html')

@user.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        user = User(username=username, email=email, password_hash=password)
        db.session.add(user)
        db.session.commit()
        flash('Registered successfully')
        return redirect(url_for('user.login'))
    return render_template('register.html')

@user.route('/profile')
def profile():
    user = User.query.get_or_404(current_user.id)
    return render_template('profile.html', user=user)

@user.route('/profile/edit', methods=['GET', 'POST'])
def edit_profile():
    if request.method == 'POST':
        user = User.query.get_or_404(current_user.id)
        user.username = request.form['username']
        user.email = request.form['email']
        user.set_password(request.form['password'])
        db.session.commit()
        flash('Profile updated successfully')
        return redirect(url_for('user.profile'))
    return render_template('profile_edit.html')
